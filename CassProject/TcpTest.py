#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tcp_test.py —— LBD18001 机械臂 CASS PLC 的 TCP 协议测试工具

对应 PLC 侧 POU: CassPou/Tcp.XML（CASS / MatrixControl，HDIC_X86STMotion）

仅供测试与联调，不参与生产控制。纯标准库，无第三方依赖。

==============================================================================
帧格式
==============================================================================

  请求   AA 55 | CMD | LEN(2,LE) | SEQ | PAYLOAD | CRC(2,LE)
  应答   AA 55 | 80  | LEN(2,LE) | SEQ | PAYLOAD | CRC(2,LE)

  LEN      payload 字节数，不含 6 字节头和 2 字节 CRC；整帧 = 8 + LEN
  CRC      CRC16-Modbus，初值 0xFFFF，多项式 0xA001，反射
           覆盖 [2 .. 5+LEN]，低字节在前
  SEQ      客户端自增，PLC 原样回传

==============================================================================
命令表（请求 PAYLOAD）
==============================================================================

  CMD   名称        PAYLOAD                       LEN     整帧
  0x00  PING        空                             0        8
  0x01  POWER_ON    空                             0        8
  0x02  POWER_OFF   空                             0        8
  0x03  HOME        空                             0        8
  0x04  MOVE        TYPE(1) SYS(1) 坐标(N×int32)  2+N×4   10+N×4
  0x05  READ_POS    TYPE(1) SYS(1)                 2       10
  0x0A  CLOSE       空                             0        8

  TYPE     0 = 三维 XYZ，1 = 六维 XYZRxRyRz
           必须等于 PLC 侧 ARM1_tsCoordType（本机为 1）
  SYS      0 = ACS 关节角，1 = MCS 笛卡尔位姿
  坐标     int32 小端，值 = 实际值 × 1000
           MCS 下 XYZ 单位 mm、RXRYRZ 单位度；ACS 下全为度

==============================================================================
应答 PAYLOAD（CMD 恒为 0x80）
==============================================================================

  status(1) | err(2,LE) | busy(1) | [N×int32]

  status   0 成功  1 参数错  2 运动失败  3 未知命令  4 未就绪  5 超时
  err      出错细节（如运动块 ErrorID），成功为 0
  busy     恒为 0（同步模型，ACK 发出时运动已完成）
  坐标     仅 READ_POS 成功时存在，编码同请求

==============================================================================
已知限制
==============================================================================

  - 同步模型：运动中 PLC 不处理任何新帧，MOVE 期间发 PING 不会回
  - 单客户端：PLC 一次只服务一个连接
  - 无停止命令：脚本端无法中止已下发的运动，急停只能在 PLC 侧做
  - 速度不可调：PLC 侧 MC_MoveDirectAbsolute 无速度引脚，
    实际速度由轴组 maxvel × 倍率决定

==============================================================================
用法
==============================================================================

  交互式（推荐人工联调）:
      python tcp_test.py --host 192.168.0.104 --port 2000

  非交互（脚本/CI 调用）:
      python tcp_test.py --host 192.168.0.104 --cmd ping
      python tcp_test.py --host 192.168.0.104 --cmd read-pos --sys mcs
      python tcp_test.py --host 192.168.0.104 --cmd move --sys acs --pose "90 -90 0 0 90 0"

  离线自检（不连 PLC，只验 CRC 与组帧）:
      python tcp_test.py --selftest

  退出码: 0 成功 / 1 连接失败 / 2 参数错误 / 3 命令失败 / 4 超时

==============================================================================
"""

from __future__ import annotations

import argparse
import math
import socket
import struct
import sys
import time

# ----------------------------------------------------------------------------
# 协议常量
# ----------------------------------------------------------------------------

SOF = b"\xAA\x55"

CMD_PING = 0x00
CMD_POWER_ON = 0x01
CMD_POWER_OFF = 0x02
CMD_HOME = 0x03
CMD_MOVE = 0x04
CMD_READ_POS = 0x05
CMD_CLOSE = 0x0A
CMD_ACK = 0x80

CMD_NAME = {
    CMD_PING: "PING",
    CMD_POWER_ON: "POWER_ON",
    CMD_POWER_OFF: "POWER_OFF",
    CMD_HOME: "HOME",
    CMD_MOVE: "MOVE",
    CMD_READ_POS: "READ_POS",
    CMD_CLOSE: "CLOSE",
}

STATUS_TEXT = {
    0: "OK",
    1: "参数错误",
    2: "运动失败",
    3: "未知命令",
    4: "未就绪(未上电/位置无效)",
    5: "超时",
}

# 设备维度：ARM1_tsCoordType
TYPE_3D = 0
TYPE_6D = 1
DEV_COORD_TYPE = TYPE_6D          # 本工程 tsCoordType = 1

SYS_ACS = 0
SYS_MCS = 1

# 超时基线
TMO_PING = 3.0
TMO_POWER = 30.0
TMO_POS = 5.0


# ----------------------------------------------------------------------------
# CRC16-Modbus
# ----------------------------------------------------------------------------

def crc16_modbus(data: bytes) -> int:
    """CRC16-Modbus：初值 0xFFFF，多项式 0xA001（反射）"""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


# ----------------------------------------------------------------------------
# 组帧 / 解析
# ----------------------------------------------------------------------------

def build_frame(cmd: int, seq: int, payload: bytes = b"") -> bytes:
    """组装一帧请求。CRC 覆盖 CMD..PAYLOAD，即 [2 .. 5+LEN]"""
    body = bytes([cmd & 0xFF]) + struct.pack("<H", len(payload)) + bytes([seq & 0xFF]) + payload
    crc = crc16_modbus(body)
    return SOF + body + struct.pack("<H", crc)


def parse_ack(cmd: int, seq: int, payload: bytes):
    """把 ACK 的 payload 解析成 (status, err, [float...])

    READ_POS 的位置数据是 int32（值 ×1000），不是 IEEE754。
    """
    status = payload[0] if len(payload) >= 1 else 0
    err = (payload[1] | (payload[2] << 8)) if len(payload) >= 3 else 0
    values = []
    if len(payload) > 4:
        n = (len(payload) - 4) // 4
        for i in range(n):
            off = 4 + i * 4
            raw = struct.unpack("<i", payload[off:off + 4])[0]
            values.append(raw / 1000.0)
    return status, err, values


# ----------------------------------------------------------------------------
# 结果结构
# ----------------------------------------------------------------------------

class Result:
    __slots__ = ("cmd", "status", "err", "values", "elapsed", "raw")

    def __init__(self, cmd, status, err, values, elapsed, raw=b""):
        self.cmd = cmd
        self.status = status
        self.err = err
        self.values = values
        self.elapsed = elapsed
        self.raw = raw

    @property
    def ok(self):
        return self.status == 0

    def line(self):
        name = CMD_NAME.get(self.cmd, "0x%02X" % self.cmd)
        flag = "OK  " if self.ok else "FAIL"
        txt = STATUS_TEXT.get(self.status, "status=%d" % self.status)
        s = "[%-8s] %s  status=%d(%s)  err=%d  %.2fs" % (
            name, flag, self.status, txt, self.err, self.elapsed)
        if self.values:
            s += "\n           " + fmt_pose(self.values)
        return s


def fmt_pose(vals):
    names = ["X", "Y", "Z", "RX", "RY", "RZ"]
    parts = []
    for i, v in enumerate(vals[:6]):
        parts.append("%s=%9.3f" % (names[i], v))
    return "  ".join(parts)


# ----------------------------------------------------------------------------
# TCP 客户端
# ----------------------------------------------------------------------------

class PlcError(Exception):
    pass


class PlcLink:
    """与 PLC 的同步一问一答连接"""

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.sock = None
        self.buf = b""
        self.seq = 0

    # -- 连接管理 ----------------------------------------------------------
    @property
    def connected(self) -> bool:
        return self.sock is not None

    def connect(self, timeout: float = 3.0):
        self.close()
        self.sock = socket.create_connection((self.host, self.port), timeout)
        self.sock.settimeout(0.2)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b""
        self.seq = 0

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        self.buf = b""

    # -- 组帧 / 收帧 -------------------------------------------------------
    def _next_seq(self) -> int:
        self.seq = self.seq % 255 + 1
        return self.seq

    def _read_frame(self, deadline: float):
        """从流里切出一帧合法帧，返回 (cmd, seq, payload)"""
        while True:
            idx = self.buf.find(SOF)
            if idx < 0:
                # 没有帧头，只保留末尾可能是半个 SOF 的 0xAA
                if self.buf.endswith(b"\xAA"):
                    self.buf = b"\xAA"
                elif self.buf:
                    self.buf = b""
            else:
                if idx > 0:
                    self.buf = self.buf[idx:]
                if len(self.buf) >= 6:
                    ln = self.buf[3] | (self.buf[4] << 8)
                    total = 8 + ln
                    if len(self.buf) >= total:
                        frame = self.buf[:total]
                        self.buf = self.buf[total:]
                        body = frame[2:6 + ln]
                        crc_rx = frame[6 + ln] | (frame[7 + ln] << 8)
                        if crc16_modbus(body) != crc_rx:
                            continue          # CRC 错：丢弃，继续找下一帧
                        if frame[2] != CMD_ACK:
                            continue          # 不是 ACK：忽略
                        return frame[2], frame[5], frame[6:6 + ln]

            remain = deadline - time.monotonic()
            if remain <= 0:
                raise TimeoutError("等待应答超时")
            self.sock.settimeout(min(0.2, remain))
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                raise PlcError("接收失败: %s" % exc)
            if not chunk:
                raise PlcError("对端关闭了连接")
            self.buf += chunk

    # -- 请求 --------------------------------------------------------------
    def request(self, cmd: int, payload: bytes = b"", timeout: float = 3.0,
                want_values: bool = False) -> Result:
        if not self.connected:
            raise PlcError("未连接")

        seq = self._next_seq()
        frame = build_frame(cmd, seq, payload)

        t0 = time.monotonic()
        try:
            self.sock.sendall(frame)
        except OSError as exc:
            raise PlcError("发送失败: %s" % exc)

        deadline = t0 + timeout
        while True:
            _, rseq, pl = self._read_frame(deadline)
            if rseq != seq:
                continue          # 不是本次请求的应答
            status, err, values = parse_ack(cmd, rseq, pl)
            if not want_values:
                values = []
            return Result(cmd, status, err, values, time.monotonic() - t0, pl)

    # -- 具体命令 ----------------------------------------------------------
    def ping(self, timeout: float = TMO_PING) -> Result:
        return self.request(CMD_PING, b"", timeout)

    def power_on(self) -> Result:
        return self.request(CMD_POWER_ON, b"", TMO_POWER)

    def power_off(self) -> Result:
        return self.request(CMD_POWER_OFF, b"", TMO_POWER)

    def home(self, timeout: float = 60.0) -> Result:
        return self.request(CMD_HOME, b"", timeout)

    def read_pos(self, sys: int = SYS_MCS) -> Result:
        payload = bytes([DEV_COORD_TYPE, sys])
        return self.request(CMD_READ_POS, payload, TMO_POS, want_values=True)

    def move(self, pose6, sys: int = SYS_MCS, timeout: float = 120.0) -> Result:
        payload = bytes([DEV_COORD_TYPE, sys]) + b"".join(
            struct.pack("<i", int(round(float(v) * 1000))) for v in pose6)
        return self.request(CMD_MOVE, payload, timeout)

    def close_session(self) -> Result:
        return self.request(CMD_CLOSE, b"", TMO_PING)


# ----------------------------------------------------------------------------
# 交互菜单
# ----------------------------------------------------------------------------

class App:
    def __init__(self, link: PlcLink, speed: float = 20.0):
        self.link = link
        self.speed = speed
        self.last_pose = None        # 上次 MOVE 用过的 6 个目标值
        self.last_sys = SYS_MCS

    # -- 打印 --------------------------------------------------------------
    def banner(self):
        state = "已连接" if self.link.connected else "未连接"
        print()
        print("=" * 62)
        print("  CASS PLC TCP 测试      %s:%d   [%s]" % (self.link.host, self.link.port, state))
        print("=" * 62)
        print("  1) PING")
        print("  2) POWER_ON")
        print("  3) POWER_OFF")
        print("  4) HOME")
        print("  5) READ_POS  (MCS  mm/deg)")
        print("  6) READ_POS  (ACS  deg)")
        print("  7) MOVE")
        print("  8) CLOSE")
        print("  9) 顺序跑全套")
        print(" 10) 连发 PING（诊断，20 次）")
        print("  R) 重新连接      0) 退出")
        print("-" * 62)

    # -- 连接检查 ----------------------------------------------------------
    def ensure(self) -> bool:
        if self.link.connected:
            return True
        print("!! 当前未连接，请选择 R 重新连接")
        return False

    # -- 单项命令 ----------------------------------------------------------
    def do_ping(self):
        self._run_simple(self.link.ping())

    def do_power_on(self):
        print("  正在上电，最多等待 %d 秒 ..." % TMO_POWER)
        res = self.link.power_on()
        print(res.line())
        if res.ok:
            print("  上电完成。位置值可能还要等一两个周期才有效，READ_POS 若返回 status=4 请稍后重试")

    def do_power_off(self):
        print("  正在下电，最多等待 %d 秒 ..." % TMO_POWER)
        self._run_simple(self.link.power_off())

    def do_home(self):
        r = self.link.read_pos(SYS_ACS)
        if r.ok and r.values:
            print("  当前关节角: " + fmt_pose(r.values))
        if not self.confirm("  回零会移动到 ARM1_lnitialPosition，确认?"):
            print("  已取消")
            return
        print("  正在回零，最多等待 60 秒 ...")
        res = self.link.home()
        print(res.line())
        if res.ok:
            chk = self.link.read_pos(SYS_ACS)
            if chk.ok:
                print("  回零后关节角: " + fmt_pose(chk.values))

    def do_read_pos(self, sys: int):
        res = self.link.read_pos(sys)
        print(res.line())
        if res.ok and res.values:
            self.last_pose = list(res.values)
            self.last_sys = sys

    # -- MOVE --------------------------------------------------------------
    def do_move(self):
        cur = self.link.read_pos(self.last_sys)
        if cur.ok and cur.values:
            print("  当前位姿: " + fmt_pose(cur.values))
            base = list(cur.values)
        else:
            print("  读取当前位姿失败(status=%d)，无法补全缺省值" % cur.status)
            base = None

        print("  坐标系 [1=MCS mm/deg, 0=ACS deg]  (默认 1): ", end="")
        sel = input().strip()
        sys_sel = SYS_ACS if sel == "0" else SYS_MCS

        print("  输入 6 个坐标 (x y z rx ry rz)，直接回车取消")
        print("  输入 cur 表示沿用当前位姿；输入单个数表示只用它替换第 1 个分量")
        raw = input("  > ").strip()
        if raw == "":
            print("  已取消")
            return

        if raw.lower() == "cur":
            if base is None:
                print("  没有可用的当前位姿")
                return
            pose = base
        else:
            parts = raw.replace(",", " ").split()
            try:
                nums = [float(p) for p in parts]
            except ValueError:
                print("  !! 存在非数字，已取消")
                return
            if len(nums) != 6:
                print("  !! 需要正好 6 个数，收到 %d 个，已取消" % len(nums))
                return
            pose = nums

        print("  目标:    " + fmt_pose(pose))
        tmo = self.estimate_timeout(base, pose)
        print("  超时按 %.0f mm/s 估算为 %.1f 秒" % (self.speed, tmo))
        if not self.confirm("  确认发送 MOVE?"):
            print("  已取消")
            return

        res = self.link.move(pose, sys_sel, tmo)
        print(res.line())

        chk = self.link.read_pos(sys_sel)
        if chk.ok and chk.values:
            print("  新位姿:  " + fmt_pose(chk.values))
            if base is not None:
                d = [chk.values[i] - base[i] for i in range(min(6, len(chk.values)))]
                print("  位移:    dX=%+.3f dY=%+.3f dZ=%+.3f dRX=%+.3f dRY=%+.3f dRZ=%+.3f"
                      % tuple(d[:6]) if len(d) >= 6 else "  位移: (维度不足)")
            self.last_pose = pose
            self.last_sys = sys_sel

    def estimate_timeout(self, base, pose) -> float:
        if base is None:
            return 120.0
        try:
            dist = math.dist(base[:3], pose[:3])
        except Exception:
            return 120.0
        if self.speed <= 0:
            return 120.0
        return max(30.0, dist / self.speed * 3.0 + 15.0)

    # -- CLOSE -------------------------------------------------------------
    def do_stress_ping(self, times: int = 20, timeout: float = 0.6, gap: float = 0.25):
        """连发 PING：判断 PLC 是"间歇读"还是"完全读不到" """
        print("  连发 %d 次 PING，每次等 %.1fs，间隔 %.2fs" % (times, timeout, gap))
        ok = 0
        for i in range(times):
            try:
                r = self.link.ping(timeout)
                if r.ok:
                    ok += 1
                    print("  #%02d OK    status=0  %.0fms" % (i + 1, r.elapsed * 1000))
                else:
                    print("  #%02d REPLY status=%d  err=%d" % (i + 1, r.status, r.err))
            except TimeoutError:
                print("  #%02d 超时" % (i + 1))
            except PlcError as exc:
                print("  #%02d 链路错: %s" % (i + 1, exc))
                break
            time.sleep(gap)
        print("  -- 成功 %d / %d --" % (ok, times))
        if ok == 0:
            print("  一次都没回：PLC 侧 recv 完全取不到数据，不是读取时机问题")
        elif ok < times:
            print("  部分成功：PLC 读取是间歇的，回 PLC 看 ARM1_tsRcvDone / RcvSize")

    def do_close(self):
        if not self.ensure():
            return
        res = self.link.close_session()
        print(res.line())
        self.link.close()
        print("  连接已关闭")
        print("  提示: PLC 需要几秒回到状态 10 才能再次 Accept，重连前稍等")

    # -- 全套 --------------------------------------------------------------
    def do_all(self):
        print("\n--- 顺序测试开始 ---")
        self.do_ping()
        self.do_power_on()
        if self.link.connected:
            self.do_read_pos(SYS_MCS)
        if self.link.connected:
            print("\n  下一步是 MOVE，需要输入目标点")
            self.do_move()
        if self.link.connected:
            self.do_home()
        if self.link.connected:
            self.do_power_off()
        if self.link.connected:
            self.do_close()
        print("--- 顺序测试结束 ---")

    # -- 工具 --------------------------------------------------------------
    def confirm(self, prompt: str) -> bool:
        print(prompt + " [y/N]: ", end="")
        return input().strip().lower() in ("y", "yes")

    def _run_simple(self, res: Result):
        print(res.line())

    # -- 主循环 ------------------------------------------------------------
    def run(self):
        while True:
            self.banner()
            try:
                choice = input("选择: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if choice in ("0", "q", "quit", "exit"):
                break
            if choice == "r":
                try:
                    self.link.connect()
                    print("  已重新连接")
                except OSError as exc:
                    print("  !! 连接失败: %s" % exc)
                continue

            need_conn = choice in ("1", "2", "3", "4", "5", "6", "7", "8", "9")
            if need_conn and not self.ensure():
                continue

            try:
                if choice == "1":
                    self.do_ping()
                elif choice == "2":
                    self.do_power_on()
                elif choice == "3":
                    self.do_power_off()
                elif choice == "4":
                    self.do_home()
                elif choice == "5":
                    self.do_read_pos(SYS_MCS)
                elif choice == "6":
                    self.do_read_pos(SYS_ACS)
                elif choice == "7":
                    self.do_move()
                elif choice == "8":
                    self.do_close()
                elif choice == "9":
                    self.do_all()
                elif choice == "10":
                    self.do_stress_ping()
                else:
                    print("  !! 无效选项")
            except TimeoutError:
                print("  !! 等待应答超时（PLC 在运动中不处理新帧，属正常）")
            except PlcError as exc:
                print("  !! %s" % exc)
                self.link.close()
            except OSError as exc:
                print("  !! 链路异常: %s" % exc)
                self.link.close()

        if self.link.connected:
            print("  正在关闭会话 ...")
            try:
                self.link.close_session()
            except Exception:
                pass
            self.link.close()
        print("已退出")


# ----------------------------------------------------------------------------
# 自检
# ----------------------------------------------------------------------------

def selftest() -> int:
    ok = True

    # 1. CRC 与 Tcp.XML 注释里的样例对比
    f = build_frame(CMD_PING, 1)
    expect = bytes.fromhex("AA5500000001C1E4")
    print("PING 帧   :", f.hex(" ").upper())
    print("期望      :", expect.hex(" ").upper())
    if f == expect:
        print("  -> 匹配\n")
    else:
        print("  -> 不匹配 !!\n")
        ok = False

    # 2. READ_POS 组帧结构
    f = build_frame(CMD_READ_POS, 2, bytes([TYPE_6D, SYS_MCS]))
    print("READ_POS 帧:", f.hex(" ").upper())
    print("  长度 %d，LEN=0x%04X，CRC 位置正确: %s\n" % (len(f), len(f) - 8, f[6:8].hex().upper()))

    # 3. MOVE 6 维组帧（int32 ×1000）
    pose = [650.0, 336.0, -61.0, 53.0, 66.0, -74.0]
    payload = bytes([TYPE_6D, SYS_MCS]) + b"".join(
        struct.pack("<i", int(round(v * 1000))) for v in pose)
    f = build_frame(CMD_MOVE, 3, payload)
    print("MOVE 帧   :", f.hex(" ").upper())
    print("  整帧 %d 字节（LEN=26 时应为 34）" % len(f))
    if len(f) != 34:
        print("  -> 长度错误 !!\n")
        ok = False
    else:
        print("  -> OK\n")

    # 4. ACK 解析（位置数据是 int32 ×1000）
    #    AA 55 80 1C 00 01 | 00 00 00 00 | 位置 6 个 int32 | CRC
    body = b"".join(struct.pack("<i", int(round(v * 1000))) for v in pose)
    ack = SOF + bytes([CMD_ACK]) + struct.pack("<H", 4 + len(body)) + bytes([1])
    ack += bytes([0, 0, 0, 0]) + body
    ack += struct.pack("<H", crc16_modbus(ack[2:]))
    cmd, seq, pl = ack[2], ack[5], ack[6:6 + 4 + len(body)]
    st, err, vals = parse_ack(cmd, seq, pl)
    print("ACK 解析  : status=%d err=%d values=%s" % (st, err, [round(v, 3) for v in vals]))
    if st != 0 or err != 0 or len(vals) != 6:
        print("  -> 解析错误 !!\n")
        ok = False
    elif any(abs(vals[i] - pose[i]) > 0.01 for i in range(6)):
        print("  -> 数值不一致 !!\n")
        ok = False
    else:
        print("  -> OK\n")

    print("自检", "通过" if ok else "失败")
    return 0 if ok else 1


# ----------------------------------------------------------------------------
# 非交互模式
# ----------------------------------------------------------------------------

EXIT_OK = 0
EXIT_CONN = 1
EXIT_ARG = 2
EXIT_FAIL = 3
EXIT_TIMEOUT = 4


def parse_pose(text: str) -> list:
    """把 "x y z rx ry rz" 或逗号分隔解析成 6 个 float"""
    parts = text.replace(",", " ").split()
    if len(parts) != 6:
        raise ValueError("需要 6 个数，收到 %d 个" % len(parts))
    return [float(p) for p in parts]


def run_command(link: PlcLink, cmd: str, pose=None, sys_mode: int = SYS_MCS,
                speed: float = 20.0) -> int:
    """执行单条命令，打印结果，返回退出码"""
    try:
        if cmd == "ping":
            res = link.ping()
        elif cmd == "power-on":
            res = link.power_on()
        elif cmd == "power-off":
            res = link.power_off()
        elif cmd == "home":
            res = link.home()
        elif cmd == "close":
            res = link.close_session()
            link.close()
        elif cmd == "read-pos":
            res = link.read_pos(sys_mode)
        elif cmd == "move":
            if pose is None:
                print("错误: move 需要 --pose \"x y z rx ry rz\"")
                return EXIT_ARG
            timeout = 120.0
            try:
                cur = link.read_pos(sys_mode)
                if cur.ok and len(cur.values) == 6:
                    dist = math.dist(cur.values[:3], pose[:3])
                    if speed > 0:
                        timeout = max(30.0, dist / speed * 3.0 + 15.0)
            except Exception:
                pass
            res = link.move(pose, sys_mode, timeout)
        else:
            print("错误: 未知命令 %s" % cmd)
            return EXIT_ARG

    except TimeoutError:
        print("TIMEOUT: PLC 未应答（运动中 PLC 不处理新帧）")
        return EXIT_TIMEOUT
    except PlcError as exc:
        print("ERROR: %s" % exc)
        return EXIT_FAIL
    except OSError as exc:
        print("ERROR: 链路异常 %s" % exc)
        return EXIT_FAIL

    print(res.line())
    return EXIT_OK if res.ok else EXIT_FAIL


# ----------------------------------------------------------------------------
# 入口
# ----------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="LBD18001 机械臂 CASS PLC TCP 协议测试",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="退出码: 0 成功 / 1 连接失败 / 2 参数错误 / 3 命令失败 / 4 超时")

    ap.add_argument("--host", default="192.168.0.104",
                    help="PLC 地址，默认 192.168.0.104")
    ap.add_argument("--port", type=int, default=2000,
                    help="PLC 端口，默认 2000")
    ap.add_argument("--speed", type=float, default=20.0,
                    help="估算 MOVE 超时用的线速度 mm/s，默认 20")
    ap.add_argument("--selftest", action="store_true",
                    help="只校验 CRC 与组帧，不连 PLC")

    ap.add_argument("--cmd",
                    choices=["ping", "power-on", "power-off", "home",
                             "read-pos", "move", "close"],
                    help="非交互执行单条命令后退出；不给则进交互菜单")
    ap.add_argument("--pose", metavar="\"X Y Z RX RY RZ\"",
                    help="MOVE 的 6 个目标值，空格或逗号分隔")
    ap.add_argument("--sys", choices=["acs", "mcs"], default="mcs",
                    help="坐标系: acs 关节角 / mcs 笛卡尔，默认 mcs")

    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    sys_mode = SYS_ACS if args.sys == "acs" else SYS_MCS

    pose = None
    if args.pose:
        try:
            pose = parse_pose(args.pose)
        except ValueError as exc:
            print("错误: --pose %s" % exc)
            return EXIT_ARG

    link = PlcLink(args.host, args.port)
    try:
        link.connect()
    except OSError as exc:
        print("连接 %s:%d 失败: %s" % (args.host, args.port, exc))
        return EXIT_CONN

    # 非交互：执行一条命令就退出
    if args.cmd:
        try:
            return run_command(link, args.cmd, pose, sys_mode, args.speed)
        finally:
            if link.connected:
                link.close()

    # 交互菜单
    app = App(link, args.speed)
    try:
        app.run()
    except KeyboardInterrupt:
        print("\n中断")
        link.close()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())