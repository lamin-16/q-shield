"""Small educational circuits on a local statevector simulator."""
from fractions import Fraction
from math import gcd, pi, sqrt

from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister, transpile
from qiskit.circuit.library import QFTGate
from qiskit.primitives import StatevectorSampler


def sample(circuit, shots=1024, seed=7):
    flat = transpile(circuit, basis_gates=["u", "cx"])
    job = StatevectorSampler(seed=seed).run([flat], shots=shots)
    return job.result()[0].data.meas.get_counts()


def bell():
    qc = QuantumCircuit(2)
    qc.h(0)
    qc.cx(0, 1)
    qc.measure_all()
    return sample(qc)


def qrng(bits=16):
    """Simulated, so only pseudo-random: never use it to make keys."""
    qc = QuantumCircuit(bits)
    qc.h(range(bits))
    qc.measure_all()
    return next(iter(sample(qc, shots=1, seed=None)))


def grover(marked="101"):
    n = len(marked)
    zeros = [i for i, bit in enumerate(reversed(marked)) if bit == "0"]
    qc = QuantumCircuit(n)

    def controlled_z():
        qc.h(n - 1)
        qc.mcx(list(range(n - 1)), n - 1)
        qc.h(n - 1)

    qc.h(range(n))
    for _ in range(int(pi / 4 * sqrt(2**n))):
        if zeros:
            qc.x(zeros)
        controlled_z()
        if zeros:
            qc.x(zeros)
        qc.h(range(n))
        qc.x(range(n))
        controlled_z()
        qc.x(range(n))
        qc.h(range(n))
    qc.measure_all()
    return sample(qc)


def _times7_mod15(power):
    u = QuantumCircuit(4)
    for _ in range(power):
        u.swap(0, 1)
        u.swap(1, 2)
        u.swap(2, 3)
        u.x(range(4))
    return u.to_gate().control()


def shor15(t=4):
    """Factor 15 with base 7. The multiplier is hand-built for this case."""
    count, work = QuantumRegister(t), QuantumRegister(4)
    result = ClassicalRegister(t, "meas")
    qc = QuantumCircuit(count, work, result)
    qc.h(count)
    qc.x(work[0])
    for k in range(t):
        qc.append(_times7_mod15(2**k), [count[k], *work])
    qc.append(QFTGate(t).inverse(), count)
    qc.measure(count, result)
    factors = set()
    for bits in sample(qc):
        r = Fraction(int(bits, 2), 2**t).limit_denominator(15).denominator
        if r % 2 == 0 and pow(7, r, 15) == 1:
            for f in (gcd(7 ** (r // 2) - 1, 15), gcd(7 ** (r // 2) + 1, 15)):
                if 1 < f < 15:
                    factors.add(f)
    return sorted(factors)
