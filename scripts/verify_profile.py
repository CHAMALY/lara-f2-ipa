#!/usr/bin/env python3
"""Offline mirror of lara's in-app signed-profile verifier.

`lara/kexploit/offsets_profile.m` verifies a served envelope before it will
apply a single offset, and fails closed with a short reason code.  When a
device build is "supported" in the offsets DB but the app refuses to run, the
reason string is the only clue the user gets -- and until now the only way to
see it was to sideload a build and read the on-device log.

This script re-implements the same checks in Python against a served envelope
(or the on-device cache file) so a maintainer can answer "will this
machine/build actually be accepted?" before shipping, and can do it in CI.

Usage:
    scripts/verify_profile.py --machine iPhone19,7 --build 24A446
    scripts/verify_profile.py --machine iPhone19,7 --build 24A446 \\
        --url https://lara-f2.pages.dev
    scripts/verify_profile.py --envelope Library/Caches/offsets_profiles/iPhone19,7-24A446.signed.v4.json \\
        --machine iPhone19,7 --build 24A446

Exit status: 0 accepted, 1 rejected (reason printed), 2 usage/IO error.
For every check the printed reason string matches the `lara_err()` code in
offsets_profile.m, so it can be grepped next to the Swift/ObjC sources.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request

# 68 lara offsets, in the same order as gLaraOffsets[] in offsets_profile.m.
LARA_OFFSETS = [
    "off_arm_kernel_saved_state_sp",
    "off_filedesc_fd_cdir",
    "off_filedesc_fd_ofiles",
    "off_fileglob_fg_data",
    "off_fileglob_fg_flag",
    "off_fileproc_fp_glob",
    "off_ipc_entry_ie_object",
    "off_ipc_port_ip_kobject",
    "off_ipc_space_is_table",
    "off_label_l_perpolicy_amfi",
    "off_label_l_perpolicy_sandbox",
    "off_namecache_nc_child_tqe_next",
    "off_namecache_nc_dvp",
    "off_namecache_nc_name",
    "off_namecache_nc_vp",
    "off_proc_p_fd",
    "off_proc_p_flag",
    "off_proc_p_list_le_next",
    "off_proc_p_list_le_prev",
    "off_proc_p_name",
    "off_proc_p_pid",
    "off_proc_p_proc_ro",
    "off_proc_p_textvp",
    "off_proc_ro_p_ucred",
    "off_proc_ro_pr_task",
    "off_task_itk_space",
    "off_task_map",
    "off_task_task_exc_guard",
    "off_task_threads_next",
    "off_thread_ast",
    "off_thread_ctid",
    "off_thread_guard_exc_info_code",
    "off_thread_mach_exc_info_code",
    "off_thread_mach_exc_info_exception_type",
    "off_thread_mach_exc_info_os_reason",
    "off_thread_machine_contextdata",
    "off_thread_machine_jop_pid",
    "off_thread_machine_kstackptr",
    "off_thread_machine_rop_pid",
    "off_thread_machine_upcb",
    "off_thread_mutex_lck_mtx_data",
    "off_thread_options",
    "off_thread_ro_tro_proc",
    "off_thread_ro_tro_task",
    "off_thread_t_tro",
    "off_thread_task_threads_next",
    "off_ucred_cr_label",
    "off_vm_map_entry_links_next",
    "off_vm_map_entry_vme_alias",
    "off_vm_map_entry_vme_object_or_delta",
    "off_vm_map_hdr",
    "off_vm_map_header_links_next",
    "off_vm_map_header_nentries",
    "off_vm_named_entry_backing_copy",
    "off_vm_named_entry_size",
    "off_vm_object_ref_count",
    "off_vm_object_vo_un1_vou_size",
    "off_vnode_v_data",
    "off_vnode_v_flag",
    "off_vnode_v_iocount",
    "off_vnode_v_mount",
    "off_vnode_v_name",
    "off_vnode_v_ncchildren_tqh_first",
    "off_vnode_v_nclinks_lh_first",
    "off_vnode_v_parent",
    "off_vnode_v_usecount",
    "off_vnode_v_writecount",
    "sizeof_ipc_entry",
]

REQUIRED_CARRIER = [
    "proc_p_fd", "filedesc_fd_ofiles", "fileproc_fp_glob", "fileglob_fg_data",
    "socket_rcv_queue", "socket_rcv_tail", "socket_rcv_flags",
    "mbuf_m_data", "mbuf_m_ext_buf", "mbuf_m_ext_size", "mbuf_m_ext_refflags",
]

PUBKEY_HEX = "1b8f2cc3a0cb59266fd90c279c054e6a236b19f8ab40c36c2e5fd1321cd476f5"


class Rejected(Exception):
    """Mirrors lara_err(): carries the exact reason code the app would print."""


# ---------------------------------------------------------------- canonical JSON

def _escape(out: list[str], s: str) -> None:
    out.append('"')
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')


def canonical(obj, out: list[str]) -> None:
    """Byte-identical to lara_json_canonical(): sorted keys, compact separators,
    integers printed as integers, no ASCII escaping."""
    if isinstance(obj, dict):
        out.append("{")
        for i, k in enumerate(sorted(obj.keys())):
            if not isinstance(k, str):
                raise Rejected("canonical-failed")
            if i:
                out.append(",")
            _escape(out, k)
            out.append(":")
            canonical(obj[k], out)
        out.append("}")
        return
    if isinstance(obj, list):
        out.append("[")
        for i, v in enumerate(obj):
            if i:
                out.append(",")
            canonical(v, out)
        out.append("]")
        return
    if isinstance(obj, str):
        _escape(out, obj)
        return
    if isinstance(obj, bool):
        out.append("true" if obj else "false")
        return
    if isinstance(obj, int):
        out.append(str(obj))
        return
    if isinstance(obj, float):
        out.append(str(int(obj)) if obj == int(obj) else repr(obj))
        return
    if obj is None:
        out.append("null")
        return
    raise Rejected("canonical-failed")


def canonical_bytes(obj) -> bytes:
    out: list[str] = []
    canonical(obj, out)
    return "".join(out).encode("utf-8")


# --------------------------------------------------------------------- Ed25519

def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:  # pragma: no cover - dependency hint
        raise SystemExit(
            "需要 cryptography: python3 -m pip install cryptography"
        )
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def decode_signature(value) -> bytes | None:
    """Mirrors lara_decode_signature(): base64 (64 bytes) or 128 hex chars."""
    if not isinstance(value, str) or not value:
        return None
    try:
        import base64

        raw = base64.b64decode(value, validate=True)
        if len(raw) == 64:
            return raw
    except Exception:
        pass
    if len(value) == 128 and re.fullmatch(r"[0-9a-fA-F]{128}", value):
        return bytes.fromhex(value)
    return None


# ----------------------------------------------------------------- profile checks

def as_u32(d, key):
    v = d.get(key) if isinstance(d, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def require_u32(d, key, reason):
    v = as_u32(d, key)
    if v is None:
        raise Rejected(reason)
    return v & 0xFFFFFFFF


def validate_root(root: dict, machine: str, build: str) -> list[str]:
    """Mirrors lara_profile_validate_root(apply=false). Returns advisory notes."""
    notes: list[str] = []
    if not isinstance(root, dict):
        raise Rejected("payload-not-object")

    pm, pb = root.get("machine"), root.get("build")
    if not isinstance(pm, str) or not isinstance(pb, str):
        raise Rejected("missing-identity")
    if pm != machine or pb != build:
        raise Rejected("machine-build-mismatch")

    schema = root.get("schema")
    ok = (isinstance(schema, int) and not isinstance(schema, bool) and schema == 1) or (
        isinstance(schema, str) and schema in ("1", "lara-offsets/v1", "lara-profile/v1")
    )
    if not ok:
        raise Rejected("schema-mismatch")

    comp = root.get("completeness")
    if not isinstance(comp, dict):
        raise Rejected("missing-completeness")
    covered, total = comp.get("covered"), comp.get("total")
    if not isinstance(covered, int) or not isinstance(total, int):
        raise Rejected("bad-completeness")
    if covered != total or total < len(LARA_OFFSETS):
        raise Rejected("incomplete-profile")

    missing = root.get("missing")
    if missing is not None and (not isinstance(missing, list) or missing):
        raise Rejected("missing-offsets")

    lo, co = root.get("lara_offsets"), root.get("carrier_offsets")
    if not isinstance(lo, dict) or not isinstance(co, dict):
        raise Rejected("missing-offset-maps")
    for name in LARA_OFFSETS:
        if not isinstance(lo.get(name), int):
            raise Rejected("missing-lara-offset")
    for name in REQUIRED_CARRIER:
        if not isinstance(co.get(name), int):
            raise Rejected("missing-carrier-offset")

    ku = root.get("kernel_uuid")
    if ku is not None and not isinstance(ku, str):
        raise Rejected("bad-kernel-uuid")

    ex = root.get("extra_db_offsets")
    if ex is not None and not isinstance(ex, dict):
        raise Rejected("bad-extra-db-offsets")

    ex_sb = ex_te = ex_is = 0
    if isinstance(ex, dict):
        if isinstance(ex.get("static_kernel_base"), int):
            ex_sb = ex["static_kernel_base"]
        if isinstance(ex.get("text_exec_base"), int):
            ex_te = ex["text_exec_base"]
        if isinstance(ex.get("image_size"), int):
            ex_is = ex["image_size"]
        if ex_sb:
            wide = 0xFFFFFE0000000000 <= ex_sb < 0xFFFFFE8000000000
            classic = 0xFFFFFF8000000000 <= ex_sb < 0xFFFFFFFF00000000
            if not wide and not classic:
                raise Rejected("bad-static-kernel-base")
            if ex_te and ex_te <= ex_sb:
                raise Rejected("bad-text-exec-base")
            if ex_te and ex_is and ex_te >= ex_sb + ex_is:
                raise Rejected("text-exec-outside-image")
        st = ex.get("ane_hwx_cpu_subtype", ex.get("hwx_cpusubtype"))
        if st is not None and (not isinstance(st, int) or not 0 < st <= 0xFFFF):
            raise Rejected("bad-hwx-cpu-subtype")

    st = root.get("ane_hwx_cpu_subtype")
    if st is not None and (not isinstance(st, int) or not 0 < st <= 0xFFFF):
        raise Rejected("bad-hwx-cpu-subtype")

    at = root.get("ane_template")
    if at is None and isinstance(ex, dict):
        at = ex.get("ane_template")
    if at is not None:
        if not isinstance(at, dict):
            raise Rejected("bad-ane-template")
        if not isinstance(at.get("schema"), int) or at["schema"] != 1 or at.get("kind") != "ane_f2_slot_map":
            raise Rejected("bad-ane-template-schema")
        store, slots = at.get("store"), at.get("slots")
        rd, benign, wr = at.get("read"), at.get("benign"), at.get("write")
        po = at.get("patch_offsets")
        por = po.get("read") if isinstance(po, dict) else None
        pow_ = po.get("write") if isinstance(po, dict) else None
        if not all(isinstance(x, dict) for x in (store, slots, rd, benign, wr, por, pow_)):
            raise Rejected("bad-ane-template-sections")
        for key in ("x20_lo", "x20_hi", "x21_lo", "x21_hi", "x28_lo", "x28_hi", "x20_add", "x28_add"):
            v = require_u32(slots, key, "bad-ane-template-slots")
            if v == 0 or v >= 0x20000000:
                raise Rejected("bad-ane-template-slots")
        store_off = require_u32(store, "offset", "bad-ane-template-store")
        if store_off == 0 or store_off > 0x10000 or store_off & 7:
            raise Rejected("bad-ane-template-store")
        for key in ("resource_offset", "pointer_offset", "final_offset", "v_sub", "delta20", "delta28"):
            require_u32(rd, key, "bad-ane-template-read")
        res_off = rd["resource_offset"] & 0xFFFFFFFF
        ptr_off = rd["pointer_offset"] & 0xFFFFFFFF
        d28 = rd["delta28"] & 0xFFFFFFFF
        if not res_off or res_off >= 0x1000 or not ptr_off or ptr_off >= 0x1000:
            raise Rejected("bad-ane-template-delta28")
        if d28 != ((res_off - store_off) & 0xFFFFFFFF):
            raise Rejected("bad-ane-template-delta28")
        for key in ("v64_low", "v64_high", "delta20", "delta28"):
            require_u32(benign, key, "bad-ane-template-benign")
        for key in ("delta28", "delta20"):
            require_u32(wr, key, "bad-ane-template-write")
        for key in ("p_x21_lo", "p_x21_hi", "p_x20_add", "p_x28_add", "v64_lo", "v64_hi", "delta20", "delta28"):
            if require_u32(por, key, "bad-ane-template-patch-read") == 0:
                raise Rejected("bad-ane-template-patch-read")
        for key in ("p_x20_lo", "p_x20_hi", "p_x21_lo", "p_x21_hi", "p_x28_add", "p_x20_add",
                    "x20_lo_value", "x20_lo_zero", "x20_hi_value", "x20_hi_zero",
                    "x21_lo_value", "x21_lo_zero", "x21_hi_value", "x21_hi_zero",
                    "x28_add_zero", "x28_add_value", "x20_add_zero", "x20_add_zero2"):
            if require_u32(pow_, key, "bad-ane-template-patch-write") == 0:
                raise Rejected("bad-ane-template-patch-write")

    vl = root.get("va_layout")
    if not isinstance(vl, dict):
        raise Rejected("missing-va-layout")
    bits = vl.get("bits")
    vmask, sbit = vl.get("va_mask"), vl.get("sign_bit")
    sext, tbt = vl.get("sign_extend_mask"), vl.get("top_byte_tag")
    tbits, tmask, tshift = vl.get("tag_bits"), vl.get("tag_mask"), vl.get("tag_shift")
    ptag, ctop = vl.get("preserve_tag"), vl.get("canonical_top_byte")
    ranges = vl.get("kernel_va_ranges")
    if not (isinstance(vl.get("schema"), int) and vl["schema"] == 1
            and vl.get("kind") == "kernel_va_layout"
            and isinstance(vl.get("active_band"), str)
            and all(isinstance(x, int) for x in (bits, vmask, sbit, sext, tbt, tbits, tmask, tshift, ptag, ctop))
            and isinstance(ranges, list) and 1 <= len(ranges) <= 4):
        raise Rejected("bad-va-layout-schema")
    wide = bits == 42
    band_ok = vl["active_band"] == ("wide" if wide else "classic")
    if not (
        bits in (39, 42)
        and band_ok
        and vmask == (1 << bits) - 1
        and sbit == 1 << (bits - 1)
        and sext == (~vmask) & 0xFFFFFFFFFFFFFFFF
        and tbits == 8
        and tmask == 0xFF00000000000000
        and tshift == 56
        and ctop == 0xFF
        and bool(tbt) == wide
        and bool(ptag) == wide
    ):
        raise Rejected("bad-va-layout-values")
    if ex_sb and ((0xFFFFFE0000000000 <= ex_sb < 0xFFFFFE8000000000) != wide):
        raise Rejected("va-layout-base-mismatch")
    for rr in ranges:
        if not isinstance(rr, list) or len(rr) != 2 or not all(isinstance(x, int) for x in rr):
            raise Rejected("bad-va-layout-range")
        if rr[0] >= rr[1]:
            raise Rejected("bad-va-layout-range-values")

    slk = root.get("slide_leak")
    if not isinstance(slk, dict):
        raise Rejected("missing-slide-leak")
    pref = slk.get("preferred")
    trig = slk.get("triggers")
    lz = trig.get("lzfse_bvxn") if isinstance(trig, dict) else None
    rf = trig.get("resourcefork") if isinstance(trig, dict) else None
    if not (isinstance(slk.get("schema"), int) and slk["schema"] == 1
            and slk.get("kind") == "kaslr_decmpfs_leak"
            and isinstance(pref, str) and pref in ("lzfse_bvxn", "resourcefork", "none")
            and isinstance(trig, dict) and isinstance(lz, dict) and isinstance(rf, dict)):
        raise Rejected("bad-slide-leak-schema")
    lza, rfa = lz.get("available"), rf.get("available")
    if not isinstance(lza, int) or not isinstance(rfa, int):
        raise Rejected("bad-slide-leak-available")
    if pref == "lzfse_bvxn" and not lza:
        raise Rejected("slide-leak-preferred-unavailable")
    if lza:
        pm = lz.get("params")
        scan = pm.get("scan") if isinstance(pm, dict) else None
        groom = pm.get("groom") if isinstance(pm, dict) else None
        if not (isinstance(pm, dict) and isinstance(scan, dict) and isinstance(groom, dict)
                and pm.get("block_magic") == "bvxn"):
            raise Rejected("bad-slide-leak-lzfse")
        for key in ("decmpfs_magic", "decmpfs_type", "uncompressed_size", "plain_len",
                    "cut", "max_miss", "kpage_off", "pread_size"):
            require_u32(pm, key, "bad-slide-leak-lzfse-params")
        for key in ("frame_chain_min_links", "stack_page_size"):
            require_u32(scan, key, "bad-slide-leak-lzfse-scan")
        for key in ("park_threads", "park_pool", "stack_size", "stack_collect_tick_s"):
            require_u32(groom, key, "bad-slide-leak-lzfse-groom")
    else:
        notes.append("slide_leak.lzfse_bvxn unavailable for this build; "
                     "slide pin relies on %s" % ("resourcefork" if pref == "resourcefork" else "no leak trigger"))

    sp = root.get("slide_pin")
    if sp is not None:
        if not isinstance(sp, dict):
            raise Rejected("bad-slide-pin")
        sl, vt, cands = sp.get("slide"), sp.get("vote"), sp.get("candidates")
        if not (isinstance(sp.get("schema"), int) and sp["schema"] == 1
                and sp.get("kind") == "kaslr_leak_lr_vote"
                and isinstance(sl, dict) and isinstance(vt, dict)
                and isinstance(cands, list) and 1 <= len(cands) <= 16):
            raise Rejected("bad-slide-pin-schema")
        for key in ("min", "max", "step", "low_bits", "low_mask"):
            if not isinstance(sl.get(key), int):
                raise Rejected("bad-slide-pin-fields")
        for key in ("min_hits", "min_distinct", "min_ratio", "require_all"):
            if not isinstance(vt.get(key), int):
                raise Rejected("bad-slide-pin-fields")
        smin, smax, step = sl["min"], sl["max"], sl["step"]
        lbits, lmask = sl["low_bits"], sl["low_mask"]
        if (smin > smax or step == 0 or step & (step - 1) or lbits == 0 or lbits >= 64
                or lmask != (1 << lbits) - 1 or vt["min_hits"] == 0
                or vt["min_distinct"] == 0 or vt["min_ratio"] == 0):
            raise Rejected("bad-slide-pin-values")
        for cd in cands:
            if not isinstance(cd, dict):
                raise Rejected("bad-slide-candidate")
            if not isinstance(cd.get("va"), int) or not isinstance(cd.get("low36"), int):
                raise Rejected("bad-slide-candidate-values")
            if (cd["va"] & lmask) != cd["low36"]:
                raise Rejected("bad-slide-candidate-values")
    return notes



# ---------------------------------------------------------------- self-test

def _expect_reject(root, machine, build, want):
    try:
        validate_root(root, machine, build)
    except Rejected as exc:
        assert str(exc) == want, "expected %s, got %s" % (want, exc)
        return
    raise AssertionError("expected rejection %s, profile was accepted" % want)


def selftest() -> int:
    """Network-free checks: the canonicalizer and the reason codes have to line
    up with offsets_profile.m or the mirror is worse than useless."""
    # canonical JSON: sorted keys, compact separators, no ASCII escaping.
    out: list[str] = []
    canonical({"b": 1, "a": [True, None, "x\u00e9"]}, out)
    assert "".join(out) == '{"a":[true,null,"x\u00e9"],"b":1}', "".join(out)

    # integers must not be printed as floats (kernel pointers are int64).
    out = []
    canonical({"va": 0xFFFFFE0000000000}, out)
    assert "".join(out) == '{"va":%d}' % 0xFFFFFE0000000000, "".join(out)

    # escapes match lara_json_escape().
    out = []
    canonical({"k": 'q"\\\n\t\x01'}, out)
    assert "".join(out) == '{"k":"q\\"\\\\\\n\\t\\u0001"}', "".join(out)

    # signature decoding: base64 or 128 hex chars, nothing else.
    assert decode_signature("not-a-signature") is None
    assert decode_signature("ab" * 63) is None
    assert decode_signature("ab" * 64) == bytes.fromhex("ab" * 64)

    # reason codes, in the order the app checks them.
    _expect_reject({}, "iPhone19,7", "24A446", "missing-identity")
    _expect_reject({"machine": "iPhone19,7", "build": "24B156"},
                   "iPhone19,7", "24A446", "machine-build-mismatch")
    _expect_reject({"machine": "iPhone19,7", "build": "24A446"}, "iPhone19,7", "24A446", "schema-mismatch")
    _expect_reject({"machine": "iPhone19,7", "build": "24A446", "schema": 1},
                   "iPhone19,7", "24A446", "missing-completeness")
    _expect_reject({"machine": "iPhone19,7", "build": "24A446", "schema": 1,
                    "completeness": {"covered": 68, "total": 68}},
                   "iPhone19,7", "24A446", "missing-offset-maps")
    _expect_reject({"machine": "iPhone19,7", "build": "24A446", "schema": 1,
                    "completeness": {"covered": 67, "total": 68}},
                   "iPhone19,7", "24A446", "incomplete-profile")

    print("self-test: OK (%d lara offsets, %d required carrier offsets)"
          % (len(LARA_OFFSETS), len(REQUIRED_CARRIER)))
    return 0

# ------------------------------------------------------------------- envelope

def verify_envelope(raw: bytes, machine: str, build: str, kernel_uuid: str | None) -> list[str]:
    env = json.loads(raw)
    if not isinstance(env, dict):
        raise Rejected("envelope-not-json")

    em, eb = env.get("machine"), env.get("build")
    if em is not None and em != machine:
        raise Rejected("envelope-machine-mismatch")
    if eb is not None and eb != build:
        raise Rejected("envelope-build-mismatch")
    env_schema = env.get("schema")
    if env_schema is not None and env_schema != 1:
        raise Rejected("envelope-schema-mismatch")

    prof = env.get("profile")
    if not isinstance(prof, dict):
        raise Rejected("unsupported-envelope-shape")

    canon = canonical_bytes(prof)
    sig_hex = env.get("signature_ed25519") or env.get("signature")
    sig = decode_signature(sig_hex)
    if sig is None:
        raise Rejected("bad-signature-encoding")

    # app order: sha256 first, then signature.
    if (env.get("sha256") or "").lower() != hashlib.sha256(canon).hexdigest():
        raise Rejected("sha256-mismatch")
    if not ed25519_verify(bytes.fromhex(PUBKEY_HEX), canon, sig):
        raise Rejected("bad-signature")

    eku = env.get("kernel_uuid")
    if eku is not None and not isinstance(eku, str):
        raise Rejected("bad-envelope-kernel-uuid")
    pku = prof.get("kernel_uuid")
    if eku and isinstance(pku, str) and pku and eku.lower() != pku.lower():
        raise Rejected("kernel-uuid-mismatch")
    if kernel_uuid and isinstance(pku, str) and pku and pku.lower() != kernel_uuid.lower():
        raise Rejected("kernel-uuid-mismatch")

    return validate_root(prof, machine, build)


def fetch(base: str, machine: str, build: str) -> bytes:
    url = "%s/v1/profile/%s/%s.json" % (
        base.rstrip("/"),
        urllib.parse.quote(machine, safe=""),
        urllib.parse.quote(build, safe=""),
    )
    # The edge rejects requests without a UA, same as the app's URLSession.
    req = urllib.request.Request(url, headers={
        "Accept": "application/json",
        "User-Agent": "lara-f2-verify-profile/1",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Verify a lara signed offsets profile offline.")
    ap.add_argument("--machine", help="e.g. iPhone19,7")
    ap.add_argument("--build", help="e.g. 24A446")
    ap.add_argument("--envelope", help="local envelope/cache file instead of a fetch")
    ap.add_argument("--url", default="https://lara-f2.pages.dev", help="profile service base URL")
    ap.add_argument("--kernel-uuid", help="device kern.uuid, if known")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--self-test", action="store_true",
                    help="run network-free checks of the mirror itself and exit")
    args = ap.parse_args(argv)
    if not args.self_test and not (args.machine and args.build):
        ap.error("--machine and --build are required (or use --self-test)")

    if args.self_test:
        return selftest()

    try:
        raw = open(args.envelope, "rb").read() if args.envelope else fetch(args.url, args.machine, args.build)
    except OSError as exc:
        print("IO error: %s" % exc, file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print("envelope-not-json: %s" % exc, file=sys.stderr)
        return 1

    try:
        notes = verify_envelope(raw, args.machine, args.build, args.kernel_uuid)
    except Rejected as exc:
        print("%s %s: REJECTED (%s)" % (args.machine, args.build, exc), file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print("%s %s: REJECTED (envelope-not-json: %s)" % (args.machine, args.build, exc), file=sys.stderr)
        return 1

    if not args.quiet:
        env = json.loads(raw)
        prof = env["profile"]
        print("%s %s: ACCEPTED" % (args.machine, args.build))
        print("  envelope   %d bytes, schema %s, kernel_uuid %s" % (
            len(raw), env.get("schema"), env.get("kernel_uuid")))
        print("  payload    sha256 %s" % (env.get("sha256") or "")[:16] + "…")
        print("  offsets    %d/%d lara, carrier=%d, va_bits=%s, ane_subtype=%s" % (
            len(prof.get("lara_offsets", {})),
            prof.get("completeness", {}).get("total", 0),
            len(prof.get("carrier_offsets", {})),
            prof.get("va_layout", {}).get("bits"),
            prof.get("ane_hwx_cpu_subtype")))
        pin = prof.get("slide_pin") or {}
        if pin:
            print("  slide_pin  %d candidates, step 0x%x, min_hits %s" % (
                len(pin.get("candidates", [])),
                (pin.get("slide") or {}).get("step", 0),
                (pin.get("vote") or {}).get("min_hits")))
        for n in notes:
            print("  note       %s" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
