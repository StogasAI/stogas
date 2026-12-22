"""Run the symbolic models and deliberately broken controls with ProVerif 2.05.

Usage: python3 tests/security/run-models.py /path/to/proverif
No solver is downloaded, and nothing is added to runtime packages.
"""

import itertools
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
receipts = (base / "receipts.pv").read_text()
binding = (base / "binding.pv").read_text()
BREAK_MLKEM, BREAK_FRODOKEM = "(* BREAK_MLKEM *)", "(* BREAK_FRODOKEM *)"
BREAK_HARDWARE, BREAK_BOOT_KEY = "(* BREAK_HARDWARE *)", "(* BREAK_BOOT_KEY *)"
BOOT_KEY_CHECK = "  if check(signed,bootkey) = t then\n"
assert setup.count(BOOT_KEY_CHECK) == 3
assert setup.count(BREAK_MLKEM) == 3 and setup.count(BREAK_FRODOKEM) == 1
# The models disclose each curve's secret, as a quantum computer would. Without these lines the
# curves hold.
P384, X448 = "  out(net,classical);\n", "  out(net,dh);\n"
assert setup.count(P384) == 2 and setup.count(X448) == 1
lattices_broken = setup.replace(BREAK_MLKEM, "out(net,pq);").replace(
    BREAK_FRODOKEM, "out(net,frodo);"
)
CHALLENGE = "binding(environment,boot,challenge,"
OPEN_SIGNER = "(* BREAK_OPEN_SIGNER *)"
assert native_tls.count(CHALLENGE) == 2
MEASUREMENT_CHECK = "  if measurement = approved then\n"
assert registration.count(MEASUREMENT_CHECK) == 2
SALT = "commit(request,salt1)"
assert receipts.count(SALT) == 1
# The algorithms of the ratchet, and the fresh private keys of each.
RATCHET = {
    "MLKEM": "out(net,(c1kem,s1kem,c2kem,s2kem));",
    "P384": "out(net,(c1dh,s1dh,c2dh,s2dh));",
    "X448": "out(net,(c1x,s1x,c2x,s2x));",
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
    # falls only with FrodoKEM as well.
    "setup-mlkem-broken": (
        setup.replace(BREAK_MLKEM, "out(net,pq);"),
        [False, False, True, True],
    ),
    "setup-frodokem-broken": (
        setup.replace(BREAK_FRODOKEM, "out(net,frodo);"),
        [True, True, True, True],
    ),
    "setup-every-kem-broken": (lattices_broken, [False, False, False, True]),
    # Without a quantum computer the curves count. With both lattice schemes broken, the first
    # key exchange has nothing left, the second stays secret while P-384 holds, and the third
    # while either curve does.
    "setup-lattices-broken-curves-hold": (
        lattices_broken.replace(P384, "").replace(X448, ""),
        [False, True, True, True],
    ),
    "setup-lattices-and-x448-broken": (
        lattices_broken.replace(P384, ""),
        [False, True, True, True],
    ),
    "setup-lattices-and-p384-broken": (
        lattices_broken.replace(X448, ""),
        [False, False, True, True],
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
    "setup-exporter-alias": (
        setup.replace("confirm(exporter,t)", "root(exporter,t)"),
        [False, False, False, True],
    ),
    "setup-unbound-ratchet": (
        setup.replace(",ratchet) in", ",boot) in")
        .replace("event accepted((h,p,boot),key)", "event accepted((h,p,boot,ratchet),key)")
        .replace("event issued((h,p,boot),key)", "event issued((h,p,boot,ratchet),key)"),
        [True, True, True, False],
    ),
    # Without ML-KEM, a transcript that leaves out the third key exchange's own part lets the
    # network replace it.
    "setup-unbound-second-exchange": (
        setup.replace(BREAK_MLKEM, "out(net,pq);")
        .replace("public(classical),public2(frodo,dh)) in", "public(classical),absent) in")
        .replace("hello(three,env,challenge,pp,pc,pf)", "hello(three,env,challenge,pp,pc,absent)")
        .replace(",ep,ec,ef,ratchet) in", ",ep,ec,none,ratchet) in"),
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
    "receipts": (receipts, [True, True]),
    "receipts-unsalted": (
        receipts.replace(SALT, "commit(request,request)"),
        [False, True],
    ),
    "receipts-boot-key-broken": (
        receipts.replace(BREAK_BOOT_KEY, "out(net,bootkey);"),
        [True, False],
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
with tempfile.TemporaryDirectory(prefix="stogas-models-") as directory:
    for name, (source, expected) in variants.items():
        path = pathlib.Path(directory) / f"{name}.pv"
        path.write_text(source)
        result = subprocess.run(
            [sys.argv[1], str(path)], capture_output=True, text=True, timeout=120
        )
        actual = re.findall(r"^RESULT .* is (true|false)\.$", result.stdout, re.MULTILINE)
        if result.returncode or actual != [str(value).lower() for value in expected]:
            print(result.stdout, result.stderr)
            raise SystemExit(f"{name}: unexpected proof result {actual}, wanted {expected}")
        print(f"{name}: {', '.join(actual)}")
