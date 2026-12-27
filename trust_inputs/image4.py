"""Check pinned global Image4 ticket signatures and signed role constraints.

This module checks archive evidence only. It implements no platform policy,
nonce service, execution authorization or guest trust handoff.
"""
from datetime import UTC, datetime
from hashlib import sha256

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyasn1.codec.der.decoder import decode
from pyasn1.codec.der.encoder import encode
from pyasn1.type import char, univ

from .materials import LEAVES, MEMBERS, ROOTS, check, member


ROLE_OID = x509.ObjectIdentifier("1.2.840.113635.100.6.1.15")
PRESENT = bytes.fromhex("a0020500")
ABSENT = bytes.fromhex("a1020500")


def der(raw):
    value, trailing = decode(raw)
    check(not trailing and encode(value) == raw, "noncanonical or trailing DER")
    return value


def fields(container):
    """Image4 SET of privately tagged SEQUENCE { IA5String key, value }."""
    check(container.tagSet == univ.Set.tagSet and 0 < len(container) <= 64, "Image4 property set")
    result = {}
    for i in range(len(container)):
        prop = container.getComponentByPosition(i)
        check(len(prop) == 2 and prop[0].tagSet == char.IA5String.tagSet and len(prop[0]) == 4,
              "property name or pair")
        key = str(prop[0])
        tags = tuple(tuple(t) for t in prop.tagSet)
        check(tags == ((0, 32, 16), (192, 32, int.from_bytes(bytes(prop[0]), "big"))),
              "private tag/name mismatch")
        check(key not in result, "duplicate Image4 property")
        result[key] = prop[1]
    return result


def enforce(rules, properties):
    for key, constraint in rules.items():
        encoded = encode(constraint)
        if encoded == PRESENT:
            check(key in properties, "missing required property " + key)
        elif encoded == ABSENT:
            check(key not in properties, "forbidden property " + key)
        else:
            check(constraint.tagSet == univ.Integer.tagSet, "unsupported constraint")
            check(key in properties and encode(properties[key]) == encoded, "constraint mismatch " + key)


def certificate_dates(cert, when):
    def utc(name):
        if hasattr(cert, name + "_utc"):
            return getattr(cert, name + "_utc")
        return getattr(cert, name).replace(tzinfo=UTC)

    before, after = utc("not_valid_before"), utc("not_valid_after")
    return dict(not_before=before.isoformat(), not_after=after.isoformat(),
                within_interval_at_tstp=None if when is None else before <= when <= after)


def signatures(data, encoded_leaf, signature, anchor, name, family):
    check(sha256(anchor).hexdigest() == ROOTS[family][3] and
          sha256(encoded_leaf).hexdigest() == LEAVES[name], "certificate pin")
    root = x509.load_der_x509_certificate(anchor)
    leaf = x509.load_der_x509_certificate(encoded_leaf)
    root.verify_directly_issued_by(root)
    leaf.verify_directly_issued_by(root)
    for is_root, cert in ((True, root), (False, leaf)):
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
        check(bc.critical and bc.value.ca is is_root and ku.critical and
              ku.value.key_cert_sign is is_root and ku.value.digital_signature is not is_root,
              "certificate purpose mismatch")
        check(isinstance(cert.public_key(), rsa.RSAPublicKey) and cert.public_key().key_size == 4096,
              "unexpected public key")
        known = {bc.oid, ku.oid} if is_root else {bc.oid, ku.oid, ROLE_OID}
        check({e.oid for e in cert.extensions if e.critical} == known, "unreviewed critical extension")
    root_ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    leaf_aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    check(root_ski == leaf_aki, "issuer key id mismatch")
    leaf.public_key().verify(signature, data, padding.PKCS1v15(), hashes.SHA384())
    return root, leaf


def evaluate_objects(leaf, body, customer, family):
    extension = leaf.extensions.get_extension_for_oid(ROLE_OID)
    rules = fields(der(extension.value.value))
    check(extension.critical and set(rules) == {"MANP", "OBJP"}, "unexpected Image4 role")
    manifest_rules, object_rules = fields(rules["MANP"]), fields(rules["OBJP"])
    signed = fields(body)
    check(signed.keys() == {"MANB"}, "unexpected signed set")
    objects = fields(signed["MANB"])
    header = fields(objects.pop("MANP"))
    enforce(manifest_rules, header)
    check("ECID" not in header and "UDID" not in header and "BNCH" not in header,
          "unexpected instance-bound properties")
    for key, source in (("BORD", "ApBoardID"), ("CHIP", "ApChipID"), ("SDOM", "ApSecurityDomain")):
        check(encode(header[key]) == encode(univ.Integer(int(customer[source], 16))),
              "model mismatch " + key)
    check(encode(header["CPRO"]) == encode(univ.Boolean(True)), "production flag")
    when = None
    if family == "macOS":
        check(encode(manifest_rules["ECID"]) == ABSENT and
              encode(header["CSEC"]) == encode(univ.Boolean(True)), "global customer role")
        for key, source in (("prtp", "ProductType"), ("tagt", "Target"), ("tatp", "TargetType"),
                            ("apmv", "ProductMarketingVersion"), ("sdkp", "SDKPlatform"),
                            ("love", "OSLongVersion")):
            check(encode(header[key]) == encode(univ.OctetString(customer["Ap," + source].encode("ascii"))),
                  "manifest identity mismatch " + key)
        check(header["tstp"].tagSet == univ.Integer.tagSet, "manifest timestamp type")
        when = datetime.fromtimestamp(int(header["tstp"]), UTC)
    else:
        check(encode(manifest_rules["UDID"]) == ABSENT and
              header["vnum"].asOctets() == customer["Ap,OSLongVersion"].encode("ascii"), "Cryptex role")

    digests = {}
    for name, value in objects.items():
        props = fields(value)
        enforce(object_rules, props)
        check(props["DGST"].tagSet == univ.OctetString.tagSet and len(props["DGST"]) == 48,
              "object digest type or size")
        if family == "macOS":
            check(set(props) == {"DGST", "EKEY", "EPRO", "ESEC"} and
                  props["EKEY"].tagSet == univ.Boolean.tagSet and
                  all(encode(props[k]) == encode(univ.Boolean(True)) for k in ("EPRO", "ESEC")),
                  "customer object security flags")
        else:
            check(set(props) == {"DGST"}, "Cryptex object properties")
        digest = bytes(props["DGST"])
        check(any(digest == item.get("Digest") for item in customer["Manifest"].values()),
              "signed object absent from customer identity")
        digests[name] = digest
    return digests, when, dict(manifest=len(manifest_rules), per_object=len(object_rules),
                               required_absent=sorted(k for k, v in manifest_rules.items() if encode(v) == ABSENT))


def ticket(raw, model, family, anchor, customer):
    name = model.prefix + family + ".im4m"
    member(raw, name)
    prefix = "Firmware/Manifests/restore/" + ("cryptex1/" if family == "cryptex1" else "")
    check(MEMBERS[name]["path"] == prefix + "macOS Customer/apticket." + model.device + ".im4m",
          "ticket path mismatch")
    m = der(raw)
    check(m.tagSet == univ.Sequence.tagSet and len(m) == 5 and
          encode(m[0]) == encode(char.IA5String("IM4M")) and encode(m[1]) == encode(univ.Integer(0)) and
          m[3].tagSet == univ.OctetString.tagSet and m[4].tagSet == univ.Sequence.tagSet and
          len(m[4]) == 1, "ticket shape")
    # der() checks exact equality to the original encoding. The signature
    # covers the encoded SET, including tag and length, never just its value.
    root, leaf = signatures(encode(m[2]), encode(m[4][0]), bytes(m[3]), anchor, name, family)
    digests, when, counts = evaluate_objects(leaf, m[2], customer, family)
    return digests, dict(member=name, sha256=MEMBERS[name]["sha256"],
                         root_sha256=ROOTS[family][3], leaf_sha256=LEAVES[name],
                         root_name=root.subject.rfc4514_string(), leaf_name=leaf.subject.rfc4514_string(),
                         signatures_verified=["root_self", "leaf_by_root", "signed_set_by_leaf"],
                         global_signature=True, certificate_role=counts, signed_objects=sorted(digests),
                         signed_tstp_utc=when.isoformat() if when else None,
                         leaf_dates=certificate_dates(leaf, when), root_dates=certificate_dates(root, when),
                         platform_policy_verified=False, personalization_verified=False)
