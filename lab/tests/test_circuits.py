import unittest

from qlab.circuits import bell, grover, qrng, shor15


class CircuitTests(unittest.TestCase):
    def test_bell(self):
        self.assertEqual(set(bell()), {"00", "11"})

    def test_qrng(self):
        self.assertEqual(len(qrng(8)), 8)

    def test_grover(self):
        counts = grover("101")
        self.assertEqual(max(counts, key=counts.get), "101")

    def test_shor(self):
        self.assertEqual(shor15(), [3, 5])
