"""Run the symbolic models and deliberately broken controls with ProVerif 2.05.

Usage: python3 tests/security/run-models.py /path/to/proverif
No solver is downloaded, and nothing is added to runtime packages.
"""

import concurrent.futures
import itertools
import os
import pathlib
import re
import subprocess
import sys
import tempfile

base = pathlib.Path(__file__).parent
setup = (base / "setup.pv").read_text()
recovery = (base / "recovery.pv").read_text()
records = (base / "records.pv").read_text()
native_tls = (base / "native_tls.pv").read_text()
registration = (base / "registration.pv").read_text()
provisioning = (base / "provisioning.pv").read_text()
receipts = (base / "receipts.pv").read_text()
binding = (base / "binding.pv").read_text()
BREAK_MLKEM, BREAK_SNTRUP = "(* BREAK_MLKEM *)", "(* BREAK_SNTRUP *)"
BREAK_HARDWARE, BREAK_BOOT_KEY = "(* BREAK_HARDWARE *)", "(* BREAK_BOOT_KEY *)"
BOOT_KEY_CHECK = "  if check(signed,bootkey) = t then\n"
assert setup.count(BOOT_KEY_CHECK) == 3
assert setup.count(BREAK_MLKEM) == 3 and setup.count(BREAK_SNTRUP) == 1
# The setup's model discloses the clients' private keys of the curves, as a quantum computer
# would. Without these lines the curves hold.
CURVE = "  out(net,curve);\n"
assert setup.count(CURVE) == 2
mlkem_broken = setup.replace(BREAK_MLKEM, "out(net,kem);")
lattices_broken = mlkem_broken.replace(BREAK_SNTRUP, "out(net,ntru);")
# What the transcript and the derivation hold of the public keys and of the ciphertexts.
HELD, HELD_CT = "letfun held(k:bitstring) = k.", "letfun heldct(c:bitstring) = c."
assert setup.count(HELD) == 1 and setup.count(HELD_CT) == 1
CHALLENGE = "binding(environment,boot,challenge,"
OPEN_SIGNER = "(* BREAK_OPEN_SIGNER *)"
assert native_tls.count(CHALLENGE) == 2
MEASUREMENT_CHECK = "  if measurement = approved then\n"
assert registration.count(MEASUREMENT_CHECK) == 2
# The delivery of a boot's secrets discloses the gateway's private key of the curve, as the setup
# discloses the clients'.
assert provisioning.count(CURVE) == 1
assert all(provisioning.count(name) == 1 for name in (BREAK_MLKEM, BREAK_SNTRUP, BREAK_HARDWARE))
SALT, EVENTS_SALT = "commit(request,salt1)", "commit(events,salt2)"
assert receipts.count(SALT) == receipts.count(EVENTS_SALT) == 1
# The commitment to the events that the gateway sent, and to those that a verifier read.
SENT_EVENTS, READ_EVENTS = "commit(sent,salt2)", "commit(read,salt2)"
assert receipts.count(SENT_EVENTS) == receipts.count(READ_EVENTS) == 1
# The algorithms of the ratchet, and the fresh private keys of each.
RATCHET = {
    "MLKEM": "out(net,(c1kem,s1kem,c2kem,s2kem));",
    "CURVE": "out(net,(c1dh,s1dh,c2dh,s2dh));",
    "SNTRUP": "out(net,(c1ntru,s1ntru,c2ntru,s2ntru));",
}


def recovery_without(*algorithms):
    """The recovery model with every fresh key of the named algorithms disclosed."""
    source = recovery
    for algorithm in algorithms:
        marker = f"(* BREAK_{algorithm} *)"
        assert source.count(marker) == 1
        source = source.replace(marker, RATCHET[algorithm])
    return source


# What the second theft finds, and the nodes above it that the server has erased.
KEPT_REPLIES, KEPT_REQUESTS = "right(left(replies1))", "right(left(requests2))"
assert recovery.count(KEPT_REPLIES) == 1 and recovery.count(KEPT_REQUESTS) == 1
BOUND = [
    "bound(sentpoint,public(clientkem),serverpoint,serverkem,ct)",
    "bound(clientpoint,clientkem,wire(public(serverdh),plus),public(serverkemkey),ct)",
]
assert all(binding.count(keys) == 1 for keys in BOUND)
variants = {
    "records-live-chain-capture": (records, [True, False, False]),
    "records-initial-retained": (
        records.replace("(* RETAIN_INITIAL *)", "out(net,initial);"),
        [False, False, False],
    ),
    "setup-classical-broken": (setup, [True, True, True, True]),
    # Every key exchange rests on ML-KEM once the curves are broken, except the third, which
    # falls only with sntrup1277 as well.
    "setup-mlkem-broken": (mlkem_broken, [False, False, True, True]),
    "setup-sntrup-broken": (
        setup.replace(BREAK_SNTRUP, "out(net,ntru);"),
        [True, True, True, True],
    ),
    "setup-every-algorithm-broken": (lattices_broken, [False, False, False, True]),
    # Without a quantum computer the curves count, and hold the second and the third key exchange
    # when both lattices are broken.
    "setup-lattices-broken-curves-hold": (
        lattices_broken.replace(CURVE, ""),
        [False, True, True, True],
    ),
    # AMD signs reports with ECDSA alone. A session survives a forged report, and a leaked
    # boot key, but not both, and not a forged report once the client stops checking the
    # boot key's signature.
    "setup-hardware-broken": (
        setup.replace(BREAK_HARDWARE, "out(net,attestation);"),
        [True, True, True, True],
    ),
    "setup-boot-key-broken": (
        setup.replace(BREAK_BOOT_KEY, "out(net,bootkey);"),
        [True, True, True, True],
    ),
    "setup-attestation-broken": (
        setup.replace(BREAK_HARDWARE, "out(net,attestation);").replace(
            BREAK_BOOT_KEY, "out(net,bootkey);"
        ),
        [False, False, False, False],
    ),
    "setup-hardware-broken-without-boot-signature": (
        setup.replace(BREAK_HARDWARE, "out(net,attestation);").replace(BOOT_KEY_CHECK, ""),
        [False, False, False, False],
    ),
    "setup-confirmation-alias": (
        setup.replace("confirm(step)", "root(step)"),
        [False, False, False, True],
    ),
    # The setup's secrets do not depend on the server's new ML-KEM key, so without it in the
    # transcript and the derivation the network could replace the key that the first turn uses.
    "setup-unbound-mlkem-key": (
        setup.replace(
            HELD,
            "letfun held(k:bitstring) = let keys(a:pk,b:pk,c:pk) = k in keys(absent,b,c) else k.",
        ),
        [True, True, True, False],
    ),
    # With ML-KEM broken as well, the network could even answer in the server's place, had the
    # transcript and the derivation left out sntrup1277.
    "setup-unbound-sntrup": (
        mlkem_broken.replace(
            HELD,
            "letfun held(k:bitstring) = let keys(a:pk,b:pk,c:pk) = k in keys(a,b,absent) else k.",
        ).replace(
            HELD_CT,
            "letfun heldct(k:bitstring) = "
            "let ciphertexts(a:bitstring,b:bitstring) = k in ciphertexts(a,none) else k.",
        ),
        [False, False, False, False],
    ),
    "native-tls-classical-broken": (native_tls, [True, True]),
    "native-tls-mlkem-broken": (native_tls.replace(BREAK_MLKEM, "out(net,pq);"), [False, True]),
    # As in setup: a connection survives a forged report, and a leaked boot key, but not both.
    "native-tls-hardware-broken": (
        native_tls.replace(BREAK_HARDWARE, "out(net,attestation);"),
        [True, True],
    ),
    "native-tls-boot-key-broken": (
        native_tls.replace(BREAK_BOOT_KEY, "out(net,bootkey);"),
        [True, True],
    ),
    "native-tls-attestation-broken": (
        native_tls.replace(BREAK_HARDWARE, "out(net,attestation);").replace(
            BREAK_BOOT_KEY, "out(net,bootkey);"
        ),
        [False, False],
    ),
    # The model hands the network the signers of older connections. They open no new connection,
    # because each attestation names its connection's challenge. Without the challenge they would.
    "native-tls-without-challenge": (
        native_tls.replace(CHALLENGE, "binding(environment,boot,boot,"),
        [False, False],
    ),
    # A signer that is stolen or forged while a client's handshake is open, as a break of ML-DSA
    # within seconds would allow, opens that connection.
    "native-tls-open-signer-leaked": (
        native_tls.replace(OPEN_SIGNER, "out(net,signer);"),
        [False, False],
    ),
    "registration": (registration, [True, True]),
    # The client checks the hardware report itself, so the evidence key alone admits no boot.
    "registration-evidence-key-broken": (
        registration.replace("(* BREAK_EVIDENCE_KEY *)", "out(net,evidence);"),
        [True, True],
    ),
    # AMD's signature is the one that registration rests on.
    "registration-hardware-broken": (
        registration.replace(BREAK_HARDWARE, "out(net,hardware);"),
        [True, False],
    ),
    "registration-measurement-unchecked": (
        registration.replace(MEASUREMENT_CHECK, ""),
        [True, False],
    ),
    # The delivery keeps its secrets while one of the lattices holds, or the curve while no quantum
    # computer exists.
    "provisioning-curve-broken": (provisioning, [True, True]),
    "provisioning-curve-and-mlkem-broken": (
        provisioning.replace(BREAK_MLKEM, "out(net,kem);"),
        [True, True],
    ),
    "provisioning-curve-and-sntrup-broken": (
        provisioning.replace(BREAK_SNTRUP, "out(net,ntru);"),
        [True, True],
    ),
    "provisioning-lattices-broken-curve-holds": (
        provisioning.replace(BREAK_MLKEM, "out(net,kem);")
        .replace(BREAK_SNTRUP, "out(net,ntru);")
        .replace(CURVE, ""),
        [True, True],
    ),
    "provisioning-every-algorithm-broken": (
        provisioning.replace(BREAK_MLKEM, "out(net,kem);").replace(BREAK_SNTRUP, "out(net,ntru);"),
        [False, False],
    ),
    "provisioning-hardware-broken": (
        provisioning.replace(BREAK_HARDWARE, "out(net,attestation);"),
        [False, False],
    ),
    "receipts": (receipts, [True, True, True]),
    "receipts-unsalted": (
        receipts.replace(SALT, "commit(request,request)"),
        [False, True, True],
    ),
    "receipts-events-unsalted": (
        receipts.replace(EVENTS_SALT, "commit(events,events)"),
        [True, False, True],
    ),
    # The response of a stream alone says nothing about the events that a client read.
    "receipts-events-unsigned": (
        receipts.replace(SENT_EVENTS, "salt2").replace(READ_EVENTS, "salt2"),
        [True, True, False],
    ),
    "receipts-boot-key-broken": (
        receipts.replace(BREAK_BOOT_KEY, "out(net,bootkey);"),
        [True, True, False],
    ),
    "recovery": (recovery, [False, True, True, True]),
    # The first reply heals the session while one of its algorithms holds, whichever that is.
    **{
        f"recovery-{'-'.join(broken).lower()}-broken": (
            recovery_without(*broken),
            [False] + [len(broken) < len(RATCHET)] * 3,
        )
        for count in range(1, len(RATCHET) + 1)
        for broken in itertools.combinations(RATCHET, count)
    },
    # A node above a used key gives it back. The first turn's replies need a tree of their own,
    # because the thief already knows every key of its requests.
    "recovery-node-above-a-reply-kept": (
        recovery.replace(KEPT_REPLIES, "left(replies1)"),
        [False, False, True, True],
    ),
    "recovery-node-above-a-request-kept": (
        recovery.replace(KEPT_REQUESTS, "left(requests2)"),
        [False, True, False, True],
    ),
    # A root that binds only the secrets lets the network change a curve point, or the sender's
    # next KEM key, without changing the root.
    "binding": (binding, [True]),
    "binding-secrets-only": (
        binding.replace(BOUND[0], "unbound").replace(BOUND[1], "unbound"),
        [False],
    ),
}


def solve(directory, name, source, expected):
    path = pathlib.Path(directory) / f"{name}.pv"
    path.write_text(source)
    result = subprocess.run([sys.argv[1], str(path)], capture_output=True, text=True, timeout=120)
    actual = re.findall(r"^RESULT .* is (true|false)\.$", result.stdout, re.MULTILINE)
    if result.returncode or actual != [str(value).lower() for value in expected]:
        print(result.stdout, result.stderr)
        raise SystemExit(f"{name}: unexpected proof result {actual}, wanted {expected}")
    return f"{name}: {', '.join(actual)}"


with (
    tempfile.TemporaryDirectory(prefix="stogas-models-") as directory,
    concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as solvers,
):
    solutions = [
        solvers.submit(solve, directory, name, *variant) for name, variant in variants.items()
    ]
    for solution in solutions:
        print(solution.result())
