#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
实验 5 - 秘密分享 (BeDoZa Protocol)
两方安全计算函数:
    f_{a,4}(x) = 1  if  a1*x1 + a2*x2 >= 4
                 0  otherwise
其中 a1, a2, x1, x2 ∈ {0,1,2,3}, 每个用 2-bit 表示.
布尔电路与 Beaver 三元组结构遵循 HW3 附件的协议描述.

直接运行:
    python secret_sharing_experiment.py
带参数运行:
    python secret_sharing_experiment.py --seed 42 --random-trials 20 \
        --trace-layer 0 --trace-gate 0 --outdir output
"""

from __future__ import annotations

import argparse
import csv
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# =============================================================================
# 1. 布尔电路定义 (与 Test.py 完全一致, HW3 附件给出的电路)
#    每个门表示为 (g, ci, wire1, wire2)
#       g  = 0  -> XOR     g  = 1 -> AND
#       ci = 0  -> wire2 是 wire 索引
#       ci = 1  -> wire2 是常数 (0 或 1)
#    wire 0..3 = Alice 输入 x_bits, wire 4..7 = Bob 输入 a_bits
# =============================================================================
CIRCUIT: List[List[Tuple[int, int, int, int]]] = [
    [(1, 0, 0, 4), (1, 0, 0, 5), (1, 0, 1, 4), (1, 0, 1, 5),
     (1, 0, 2, 6), (1, 0, 2, 7), (1, 0, 3, 6), (1, 0, 3, 7)],
    [(0, 1, 0, 0), (1, 0, 1, 2), (0, 0, 1, 2), (0, 1, 3, 0),
     (0, 1, 4, 0), (1, 0, 5, 6), (0, 0, 5, 6), (0, 1, 7, 0)],
    [(1, 0, 0, 1), (0, 0, 0, 1), (0, 1, 2, 0), (0, 1, 3, 0),
     (1, 0, 4, 5), (0, 0, 4, 5), (0, 1, 6, 0), (0, 1, 7, 0)],
    [(1, 0, 0, 4), (0, 0, 0, 4), (1, 0, 1, 5), (0, 0, 1, 5),
     (1, 0, 2, 6), (0, 0, 2, 6), (1, 0, 3, 7), (0, 0, 3, 7)],
    [(0, 1, 0, 0), (0, 1, 1, 0), (0, 1, 2, 0), (0, 1, 3, 0),
     (0, 1, 4, 0), (1, 0, 5, 6), (0, 0, 5, 6), (0, 1, 7, 0)],
    [(0, 1, 0, 0), (0, 1, 1, 0), (0, 1, 2, 0), (0, 1, 3, 0),
     (0, 0, 4, 5), (0, 1, 6, 0), (0, 1, 7, 0)],
    [(0, 1, 0, 0), (0, 1, 1, 0), (0, 1, 2, 0), (1, 0, 3, 4),
     (0, 0, 3, 4), (0, 1, 5, 0), (0, 1, 6, 0)],
    [(0, 1, 0, 0), (0, 1, 1, 0), (0, 0, 2, 3), (0, 1, 4, 0),
     (0, 1, 5, 0), (0, 1, 6, 0)],
    [(0, 1, 0, 0), (1, 0, 1, 2), (0, 0, 1, 2), (0, 1, 3, 0),
     (0, 1, 4, 0), (0, 1, 5, 0)],
    [(0, 0, 0, 1), (0, 1, 2, 0), (0, 1, 3, 0), (0, 1, 4, 0), (0, 1, 5, 0)],
    [(1, 0, 0, 1), (0, 0, 0, 1), (0, 1, 2, 0)],
    [(0, 0, 0, 1), (0, 1, 2, 0)],
    [(1, 0, 0, 1), (0, 0, 0, 1)],
    [(0, 0, 0, 1)],
]
N_INPUT_HALF = 4    # 每方输入 wire 数
N_AND = 21          # 协议中 AND([x],[y]) 门个数 (= Beaver triple 个数)
N_LAYER = len(CIRCUIT)


# =============================================================================
# 2. 明文 (非秘密) 工具函数: 用于生成 expected, 以及为 trace 提供参考真值
# =============================================================================
def plain_expected(a_bits: List[int], x_bits: List[int]) -> int:
    """直接按明文计算 f_{a,4}(x), 用来对比秘密分享的结果."""
    a1 = 2 * a_bits[0] + a_bits[1]
    a2 = 2 * a_bits[2] + a_bits[3]
    x1 = 2 * x_bits[0] + x_bits[1]
    x2 = 2 * x_bits[2] + x_bits[3]
    return 1 if (a1 * x1 + a2 * x2) >= 4 else 0


def plain_eval_circuit(input_wires: List[int]) -> List[List[int]]:
    """明文执行电路, 返回每一层结束后所有 wire 的值. 仅用于 trace 校验."""
    layer_outputs = [list(input_wires)]
    cur = list(input_wires)
    for layer in CIRCUIT:
        nxt = []
        for (g, ci, w1, w2) in layer:
            if g == 0:                     # XOR
                nxt.append(cur[w1] ^ (w2 if ci == 1 else cur[w2]))
            else:                          # AND
                nxt.append(cur[w1] & (w2 if ci == 1 else cur[w2]))
        cur = nxt
        layer_outputs.append(list(cur))
    return layer_outputs


# =============================================================================
# 3. Dealer: 离线阶段, 生成 t 个 Beaver 三元组并秘密分享
# =============================================================================
class Dealer:
    """可信第三方. 生成 (u, v, w=u·v), 并把 (u,v,w) 各自分片发给 Alice / Bob."""

    def __init__(self, n_and: int, rng: random.Random):
        self.n_and = n_and
        self.u = [rng.randint(0, 1) for _ in range(n_and)]
        self.v = [rng.randint(0, 1) for _ in range(n_and)]
        self.w = [self.u[i] & self.v[i] for i in range(n_and)]
        self.u_A = [rng.randint(0, 1) for _ in range(n_and)]
        self.v_A = [rng.randint(0, 1) for _ in range(n_and)]
        self.w_A = [rng.randint(0, 1) for _ in range(n_and)]
        self.u_B = [self.u[i] ^ self.u_A[i] for i in range(n_and)]
        self.v_B = [self.v[i] ^ self.v_A[i] for i in range(n_and)]
        self.w_B = [self.w[i] ^ self.w_A[i] for i in range(n_and)]

    def to_alice(self):
        return list(self.u_A), list(self.v_A), list(self.w_A)

    def to_bob(self):
        return list(self.u_B), list(self.v_B), list(self.w_B)


# =============================================================================
# 4. 单个门的 trace 记录
# =============================================================================
@dataclass
class GateTrace:
    layer: int
    gate_index: int
    gate_type: str
    wire1: int
    wire2: int
    wire1_plain: int
    wire2_plain: int
    expected_plain_output: int
    x_A: int
    x_B: int
    y_A: int
    y_B: int
    and_idx: Optional[int] = None
    u: Optional[int] = None
    v: Optional[int] = None
    w: Optional[int] = None
    u_A: Optional[int] = None
    u_B: Optional[int] = None
    v_A: Optional[int] = None
    v_B: Optional[int] = None
    w_A: Optional[int] = None
    w_B: Optional[int] = None
    alice_send_d_share: Optional[int] = None   # x_A XOR u_A
    alice_send_e_share: Optional[int] = None   # y_A XOR v_A
    bob_d_share: Optional[int] = None          # x_B XOR u_B
    bob_e_share: Optional[int] = None          # y_B XOR v_B
    d: Optional[int] = None                    # 公开的 d = x XOR u
    e: Optional[int] = None                    # 公开的 e = y XOR v
    z_A: int = 0
    z_B: int = 0
    gate_secure_output: int = 0
    checks: Dict[str, bool] = field(default_factory=dict)


# =============================================================================
# 5. 主协议: BeDoZa
# =============================================================================
class BeDoZaProtocol:
    """模拟 Alice / Bob 在 Dealer 协助下安全计算电路 CIRCUIT."""

    def __init__(self, x_bits: List[int], a_bits: List[int], rng: random.Random,
                 trace_layer: int = 0, trace_gate: int = 0):
        assert len(x_bits) == N_INPUT_HALF
        assert len(a_bits) == N_INPUT_HALF
        self.x_bits = list(x_bits)
        self.a_bits = list(a_bits)
        self.rng = rng
        self.trace_layer = trace_layer
        self.trace_gate = trace_gate
        self.trace: Optional[GateTrace] = None
        # 保存明文运算用于 trace 校验 (协议本身不使用)
        self._plain_layers = plain_eval_circuit(self.x_bits + self.a_bits)

    # -------- offline 阶段在 run() 里被显式调用 --------

    def run(self) -> int:
        # ---- 1) Offline phase ----
        dealer = Dealer(N_AND, self.rng)
        u_A, v_A, w_A = dealer.to_alice()
        u_B, v_B, w_B = dealer.to_bob()
        self._dealer = dealer    # 仅 trace 用

        # ---- 2) Online phase: input wires sharing ----
        # Alice 持有数组 A, Bob 持有数组 B, 保证对每个输入 wire i: A[i] XOR B[i] = wire_i
        A = [0] * (2 * N_INPUT_HALF)
        B = [0] * (2 * N_INPUT_HALF)

        # Share(A, x_i): Alice 随机选 A[i], 把 B[i] = x_i XOR A[i] 发给 Bob
        for i in range(N_INPUT_HALF):
            A[i] = self.rng.randint(0, 1)
            B[i] = self.x_bits[i] ^ A[i]
        # Share(B, x_{n+i}): Bob 随机选 B[n+i], 把 A[n+i] = a_i XOR B[n+i] 发给 Alice
        for i in range(N_INPUT_HALF):
            B[N_INPUT_HALF + i] = self.rng.randint(0, 1)
            A[N_INPUT_HALF + i] = self.a_bits[i] ^ B[N_INPUT_HALF + i]

        # ---- 3) Online phase: layer-by-layer evaluation ----
        and_counter = 0
        for layer_idx, layer in enumerate(CIRCUIT):
            A, B, and_counter = self._evaluate_layer(
                layer_idx, layer, A, B,
                u_A, v_A, w_A, u_B, v_B, w_B,
                and_counter,
            )

        # ---- 4) OpenTo(A, [z]): 输出层只有 1 根 wire, Bob 把 B[0] 发给 Alice ----
        assert len(A) == 1 and len(B) == 1, "最后一层应只剩一根输出 wire"
        z = A[0] ^ B[0]
        return z

    def _evaluate_layer(self, layer_idx, layer, A, B,
                        u_A, v_A, w_A, u_B, v_B, w_B,
                        and_counter):
        """评估第 layer_idx 层. 返回 (新 A, 新 B, 更新后的 and_counter)."""
        n_gates = len(layer)
        z_A = [0] * n_gates
        z_B = [0] * n_gates

        for i, (g, ci, w1, w2) in enumerate(layer):
            is_trace = (layer_idx == self.trace_layer and i == self.trace_gate)

            if g == 0:  # ---------------- XOR ----------------
                if ci == 1:                          # XOR([x], c)
                    z_A[i] = A[w1] ^ w2
                    z_B[i] = B[w1]                  # Bob 不动
                    gtype = 'XOR([x],c)'
                    y_A_val, y_B_val, w2_plain = -1, -1, w2
                else:                                # XOR([x],[y])
                    z_A[i] = A[w1] ^ A[w2]
                    z_B[i] = B[w1] ^ B[w2]
                    gtype = 'XOR([x],[y])'
                    y_A_val, y_B_val, w2_plain = A[w2], B[w2], (A[w2] ^ B[w2])
                if is_trace:
                    self._capture_local(layer_idx, i, gtype, w1, w2,
                                        A[w1], B[w1], y_A_val, y_B_val,
                                        w2_plain, z_A[i], z_B[i])

            else:        # ---------------- AND ----------------
                if ci == 1:                          # AND([x], c)
                    z_A[i] = A[w1] & w2
                    z_B[i] = B[w1] & w2
                    if is_trace:
                        self._capture_local(layer_idx, i, 'AND([x],c)',
                                            w1, w2, A[w1], B[w1], -1, -1,
                                            w2, z_A[i], z_B[i])
                else:                                # AND([x], [y]) — 需要 Beaver
                    q = and_counter
                    # --- 步骤 1: Alice 计算 [d]_A = x_A XOR u_A, [e]_A = y_A XOR v_A
                    d_share_A = A[w1] ^ u_A[q]
                    e_share_A = A[w2] ^ v_A[q]
                    # --- 步骤 2: 发送 ANDS[i] = (d_share_A, e_share_A, q) 给 Bob
                    # --- 步骤 3: Bob 计算 [d]_B = x_B XOR u_B, [e]_B = y_B XOR v_B
                    d_share_B = B[w1] ^ u_B[q]
                    e_share_B = B[w2] ^ v_B[q]
                    # --- 步骤 4: 双方公开 d, e (= Open([d]), Open([e]))
                    d = d_share_A ^ d_share_B       # == (A[w1]^B[w1]) XOR (u_A[q]^u_B[q]) = x XOR u
                    e = e_share_A ^ e_share_B       # == y XOR v
                    # --- 步骤 5: [z] = [w] ⊕ (e·[x]) ⊕ (d·[y]) ⊕ (e·d)
                    # 把常数项 (e·d) 全放给 Bob (Alice 与 Bob 自由约定)
                    z_A[i] = w_A[q] ^ (e & A[w1]) ^ (d & A[w2])
                    z_B[i] = w_B[q] ^ (e & B[w1]) ^ (d & B[w2]) ^ (e & d)

                    if is_trace:
                        self._capture_AND(
                            layer_idx, i, w1, w2,
                            A[w1], B[w1], A[w2], B[w2],
                            q, d_share_A, e_share_A,
                            d_share_B, e_share_B, d, e,
                            z_A[i], z_B[i], u_A, v_A, w_A, u_B, v_B, w_B,
                        )
                    and_counter += 1

        return z_A, z_B, and_counter

    # ---------- trace 捕获 ----------
    def _capture_AND(self, layer_idx, i, w1, w2,
                     x_A, x_B, y_A, y_B,
                     q, d_share_A, e_share_A,
                     d_share_B, e_share_B, d, e,
                     z_A_val, z_B_val,
                     u_A, v_A, w_A, u_B, v_B, w_B):
        wire1_plain = x_A ^ x_B
        wire2_plain = y_A ^ y_B
        expected = wire1_plain & wire2_plain
        gate_out = z_A_val ^ z_B_val
        u, v, w = self._dealer.u[q], self._dealer.v[q], self._dealer.w[q]

        tr = GateTrace(
            layer=layer_idx, gate_index=i,
            gate_type='AND([x],[y])',
            wire1=w1, wire2=w2,
            wire1_plain=wire1_plain, wire2_plain=wire2_plain,
            expected_plain_output=expected,
            x_A=x_A, x_B=x_B, y_A=y_A, y_B=y_B,
            and_idx=q,
            u=u, v=v, w=w,
            u_A=u_A[q], u_B=u_B[q],
            v_A=v_A[q], v_B=v_B[q],
            w_A=w_A[q], w_B=w_B[q],
            alice_send_d_share=d_share_A, alice_send_e_share=e_share_A,
            bob_d_share=d_share_B, bob_e_share=e_share_B,
            d=d, e=e,
            z_A=z_A_val, z_B=z_B_val,
            gate_secure_output=gate_out,
        )
        tr.checks = {
            'x_A XOR x_B == wire1_plain': (x_A ^ x_B) == wire1_plain,
            'y_A XOR y_B == wire2_plain': (y_A ^ y_B) == wire2_plain,
            'u_A XOR u_B == u':           (tr.u_A ^ tr.u_B) == u,
            'v_A XOR v_B == v':           (tr.v_A ^ tr.v_B) == v,
            'w_A XOR w_B == w':           (tr.w_A ^ tr.w_B) == w,
            'w == u AND v':               w == (u & v),
            'd == x XOR u':               d == (wire1_plain ^ u),
            'e == y XOR v':               e == (wire2_plain ^ v),
            'z_A XOR z_B == x AND y':     gate_out == expected,
        }
        self.trace = tr

    def _capture_local(self, layer_idx, i, gtype, w1, w2,
                       x_A, x_B, y_A, y_B, wire2_plain,
                       z_A_val, z_B_val):
        wire1_plain = x_A ^ x_B
        if 'AND' in gtype:
            expected = wire1_plain & wire2_plain
        else:
            expected = wire1_plain ^ wire2_plain
        gate_out = z_A_val ^ z_B_val
        tr = GateTrace(
            layer=layer_idx, gate_index=i,
            gate_type=gtype,
            wire1=w1, wire2=w2,
            wire1_plain=wire1_plain, wire2_plain=wire2_plain,
            expected_plain_output=expected,
            x_A=x_A, x_B=x_B, y_A=y_A, y_B=y_B,
            z_A=z_A_val, z_B=z_B_val,
            gate_secure_output=gate_out,
        )
        tr.checks = {'z_A XOR z_B == plain output': gate_out == expected}
        self.trace = tr


# =============================================================================
# 6. trace 打印
# =============================================================================
def format_trace(tr: GateTrace) -> str:
    L = []
    L.append(f"========== Trace: Layer {tr.layer} Gate {tr.gate_index} ==========")
    L.append(f"Gate type           : {tr.gate_type}")
    L.append(f"Wire1 index         : {tr.wire1}")
    if tr.gate_type.endswith(',c)'):
        L.append(f"Wire2 constant      : {tr.wire2}")
    else:
        L.append(f"Wire2 index         : {tr.wire2}")
    L.append("")
    L.append("--- Plaintext (reference) ---")
    L.append(f"wire1_plain  (= x_A XOR x_B)  = {tr.wire1_plain}")
    if tr.gate_type.endswith(',c)'):
        L.append(f"wire2_plain  (constant)       = {tr.wire2_plain}")
    else:
        L.append(f"wire2_plain  (= y_A XOR y_B)  = {tr.wire2_plain}")
    L.append(f"expected gate output           = {tr.expected_plain_output}")
    L.append("")
    L.append("--- Input shares ---")
    L.append(f"Alice's share of wire1  x_A = {tr.x_A}")
    L.append(f"Bob's   share of wire1  x_B = {tr.x_B}")
    if not tr.gate_type.endswith(',c)'):
        L.append(f"Alice's share of wire2  y_A = {tr.y_A}")
        L.append(f"Bob's   share of wire2  y_B = {tr.y_B}")

    if tr.and_idx is not None:
        L.append("")
        L.append(f"--- Beaver triple #{tr.and_idx} ---")
        L.append(f"u   = {tr.u}     v   = {tr.v}     w (= u·v) = {tr.w}")
        L.append(f"u_A = {tr.u_A}   u_B = {tr.u_B}   (u_A XOR u_B = {tr.u_A ^ tr.u_B})")
        L.append(f"v_A = {tr.v_A}   v_B = {tr.v_B}   (v_A XOR v_B = {tr.v_A ^ tr.v_B})")
        L.append(f"w_A = {tr.w_A}   w_B = {tr.w_B}   (w_A XOR w_B = {tr.w_A ^ tr.w_B})")
        L.append("")
        L.append("--- AND([x],[y]) sub-protocol ---")
        L.append(f"Alice -> Bob : ANDS[i] = (x_A XOR u_A, y_A XOR v_A, q)")
        L.append(f"             = ({tr.alice_send_d_share}, {tr.alice_send_e_share}, {tr.and_idx})")
        L.append(f"Bob computes : [d]_B = x_B XOR u_B = {tr.bob_d_share}")
        L.append(f"               [e]_B = y_B XOR v_B = {tr.bob_e_share}")
        L.append(f"Open([d])    : d = {tr.alice_send_d_share} XOR {tr.bob_d_share} = {tr.d}   (== x XOR u = {tr.wire1_plain ^ tr.u})")
        L.append(f"Open([e])    : e = {tr.alice_send_e_share} XOR {tr.bob_e_share} = {tr.e}   (== y XOR v = {tr.wire2_plain ^ tr.v})")
        L.append(f"Bob's   z_B = w_B XOR (e·x_B) XOR (d·y_B) XOR (e·d) = {tr.z_B}")
        L.append(f"Alice's z_A = w_A XOR (e·x_A) XOR (d·y_A)           = {tr.z_A}")
    else:
        L.append("")
        L.append("--- Local gate computation ---")
        L.append(f"Alice's output share z_A = {tr.z_A}")
        L.append(f"Bob's   output share z_B = {tr.z_B}")

    L.append("")
    L.append("--- Verification ---")
    L.append(f"Secure gate output  z_A XOR z_B = {tr.gate_secure_output}")
    L.append(f"Plain expected output           = {tr.expected_plain_output}")
    L.append(f"=>  z_A XOR z_B == expected ?   {tr.gate_secure_output == tr.expected_plain_output}")
    L.append("")
    L.append("--- All consistency checks ---")
    for k, v in tr.checks.items():
        L.append(f"  [{'PASS' if v else 'FAIL'}] {k}")
    return "\n".join(L)


# =============================================================================
# 7. 实验入口
# =============================================================================
def run_one(x_bits, a_bits, seed: int,
            trace_layer: int = 0, trace_gate: int = 0
            ) -> Tuple[int, Optional[GateTrace]]:
    rng = random.Random(seed)
    proto = BeDoZaProtocol(x_bits, a_bits, rng, trace_layer, trace_gate)
    z = proto.run()
    return z, proto.trace


def to_int(a_bits, x_bits):
    a1 = 2 * a_bits[0] + a_bits[1]
    a2 = 2 * a_bits[2] + a_bits[3]
    x1 = 2 * x_bits[0] + x_bits[1]
    x2 = 2 * x_bits[2] + x_bits[3]
    return a1, a2, x1, x2


def main():
    ap = argparse.ArgumentParser(
        description="BeDoZa secret-sharing experiment for f_{a,4}(x).")
    ap.add_argument("--seed", type=int, default=2024,
                    help="主随机种子, 控制 Dealer / 输入分片随机性.")
    ap.add_argument("--random-trials", type=int, default=10,
                    help="随机实验次数.")
    ap.add_argument("--trace-layer", type=int, default=0,
                    help="要 trace 的电路层 index.")
    ap.add_argument("--trace-gate", type=int, default=0,
                    help="要 trace 的门在该层中的 index.")
    ap.add_argument("--outdir", type=str, default="output",
                    help="输出目录.")
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    # ---------- A. 固定示例 ----------
    print("========== Demo Case ==========")
    a_bits_demo = [0, 1, 1, 1]
    x_bits_demo = [0, 1, 0, 1]
    expected_demo = plain_expected(a_bits_demo, x_bits_demo)
    z_demo, trace_demo = run_one(
        x_bits_demo, a_bits_demo, args.seed,
        args.trace_layer, args.trace_gate)
    demo_a1, demo_a2, demo_x1, demo_x2 = to_int(a_bits_demo, x_bits_demo)
    print(f"a_bits        = {a_bits_demo}")
    print(f"x_bits        = {x_bits_demo}")
    print(f"a1, a2        = {demo_a1}, {demo_a2}")
    print(f"x1, x2        = {demo_x1}, {demo_x2}")
    print(f"a1*x1 + a2*x2 = {demo_a1 * demo_x1 + demo_a2 * demo_x2}")
    print(f"expected      = {expected_demo}")
    print(f"secure_z      = {z_demo}")
    demo_pass = (z_demo == expected_demo)
    print(f"=> {'PASS' if demo_pass else 'FAIL'}")
    print()

    # ---------- B. Trace ----------
    trace_text = format_trace(trace_demo) if trace_demo else "(no trace captured)"
    print(trace_text)
    print()

    # 写 demo_trace.txt
    demo_path = outdir / "demo_trace.txt"
    with demo_path.open("w", encoding="utf-8") as f:
        f.write("========== Demo Case ==========\n")
        f.write(f"a_bits        = {a_bits_demo}\n")
        f.write(f"x_bits        = {x_bits_demo}\n")
        f.write(f"a1, a2        = {demo_a1}, {demo_a2}\n")
        f.write(f"x1, x2        = {demo_x1}, {demo_x2}\n")
        f.write(f"a1*x1 + a2*x2 = {demo_a1 * demo_x1 + demo_a2 * demo_x2}\n")
        f.write(f"expected      = {expected_demo}\n")
        f.write(f"secure_z      = {z_demo}\n")
        f.write(f"result        = {'PASS' if demo_pass else 'FAIL'}\n\n")
        f.write(trace_text + "\n")

    # ---------- C. 随机实验 ----------
    print("========== Random Experiments ==========")
    rnd = random.Random(args.seed + 1)
    rand_rows = []
    rand_pass_count = 0
    for k in range(args.random_trials):
        ab = [rnd.randint(0, 1) for _ in range(N_INPUT_HALF)]
        xb = [rnd.randint(0, 1) for _ in range(N_INPUT_HALF)]
        exp = plain_expected(ab, xb)
        sub_seed = rnd.randint(0, 2**31 - 1)
        zz, _ = run_one(xb, ab, sub_seed)
        ok = (zz == exp)
        rand_pass_count += int(ok)
        a1_, a2_, x1_, x2_ = to_int(ab, xb)
        print(f"[{k + 1:02d}] x_bits={xb}  a_bits={ab}  "
              f"(x1,x2,a1,a2)=({x1_},{x2_},{a1_},{a2_})  "
              f"a1*x1+a2*x2={a1_ * x1_ + a2_ * x2_}  "
              f"expected={exp}  secure_z={zz}  "
              f"{'PASS' if ok else 'FAIL'}")
        rand_rows.append([k + 1, xb, ab, x1_, x2_, a1_, a2_, exp, zz, ok])
    print(f"-> {rand_pass_count}/{args.random_trials} random trials passed")
    print()

    with (outdir / "random_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["trial", "x_bits", "a_bits", "x1", "x2", "a1", "a2",
                    "expected", "secure_z", "pass"])
        for r in rand_rows:
            w.writerow(r)

    # ---------- D. 256 组全量 ----------
    print("========== Exhaustive 256 Experiments ==========")
    total = 0
    passed = 0
    failed_rows = []
    full_rows = []
    seed_full = args.seed + 1000
    for a1 in range(4):
        for a2 in range(4):
            for x1 in range(4):
                for x2 in range(4):
                    ab = [(a1 >> 1) & 1, a1 & 1, (a2 >> 1) & 1, a2 & 1]
                    xb = [(x1 >> 1) & 1, x1 & 1, (x2 >> 1) & 1, x2 & 1]
                    exp = plain_expected(ab, xb)
                    zz, _ = run_one(xb, ab, seed_full)
                    seed_full += 1
                    ok = (zz == exp)
                    total += 1
                    passed += int(ok)
                    full_rows.append([x1, x2, a1, a2, xb, ab, exp, zz, ok])
                    if not ok:
                        failed_rows.append([x1, x2, a1, a2, xb, ab, exp, zz])
    print(f"total  = {total}")
    print(f"passed = {passed}")
    print(f"failed = {total - passed}")
    if failed_rows:
        print("Failed cases:")
        for r in failed_rows:
            print(f"  x1={r[0]} x2={r[1]} a1={r[2]} a2={r[3]} "
                  f"x_bits={r[4]} a_bits={r[5]} expected={r[6]} got={r[7]}")
    print()

    with (outdir / "all_256_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["x1", "x2", "a1", "a2", "x_bits", "a_bits",
                    "expected", "secure_z", "pass"])
        for r in full_rows:
            w.writerow(r)

    # ---------- Summary ----------
    summary_path = outdir / "summary.txt"
    overall_ok = (demo_pass
                  and rand_pass_count == args.random_trials
                  and passed == total)
    trace_all_ok = bool(trace_demo) and all(trace_demo.checks.values())
    with summary_path.open("w", encoding="utf-8") as f:
        f.write("========== Experiment 5: Secret Sharing - Summary ==========\n\n")
        f.write(f"Seed                       : {args.seed}\n")
        f.write(f"Random trials              : {args.random_trials}\n")
        f.write(f"Trace target gate          : layer={args.trace_layer}, "
                f"gate={args.trace_gate}\n\n")

        f.write("--- A. Fixed demo case ---\n")
        f.write(f"a_bits = {a_bits_demo}, x_bits = {x_bits_demo}\n")
        f.write(f"(a1,a2,x1,x2) = ({demo_a1},{demo_a2},{demo_x1},{demo_x2}),  "
                f"a1*x1+a2*x2 = {demo_a1 * demo_x1 + demo_a2 * demo_x2}\n")
        f.write(f"expected = {expected_demo},  secure_z = {z_demo},  "
                f"result = {'PASS' if demo_pass else 'FAIL'}\n\n")

        f.write("--- B. Random experiments ---\n")
        f.write(f"{rand_pass_count} / {args.random_trials} passed\n\n")

        f.write("--- C. Exhaustive 256 experiments ---\n")
        f.write(f"total = {total}, passed = {passed}, "
                f"failed = {total - passed}\n\n")

        f.write(f"--- D. Gate-level trace verification "
                f"(Layer {args.trace_layer} Gate {args.trace_gate}) ---\n")
        if trace_demo:
            f.write(f"all gate-trace checks passed: {trace_all_ok}\n")
            for k, v in trace_demo.checks.items():
                f.write(f"  [{'PASS' if v else 'FAIL'}] {k}\n")
        else:
            f.write("(no trace captured)\n")
        f.write("\n")

        f.write(f"OVERALL: "
                f"{'ALL PASS — secure outputs match plaintext on every input' if overall_ok else 'FAIL — see CSV / log above'}\n")

    print(f"Outputs saved under: {outdir.resolve()}")
    print(f"  - demo_trace.txt")
    print(f"  - random_results.csv")
    print(f"  - all_256_results.csv")
    print(f"  - summary.txt")


if __name__ == "__main__":
    main()
