"""Compare recovery pthread registration with three original XNU link products."""
import argparse
import json
from pathlib import Path
import struct

from . import pthread_kernel as kernel, pthread_user as user
from .pthread_user import check

# Packed public _pthread_registration_data from libpthread-539.100.4.
# Its version records a byte count. It is distinct from the kernel callback table version.
PUBLIC = struct.Struct("<QQQIIIQIII")
REQUIRED = 0x02 | 0x04 | 0x08 | 0x10 | 0x40000000
PROVIDED = REQUIRED | 0x01 | 0x40 | 0x80 | 0x100


def compare(client, provider):
    check(client["selector"] == provider["selector"] == kernel.SELECTOR, "syscall selector")
    check((provider["arguments"], provider["callback_table_version"],
           provider["registration_slot"], provider["forwarded_user_fields"]) == (7, 0, 88, 6),
          "unexpected registration route")
    declared = client["declared_bytes"]
    cap = provider["maximum_copy_bytes"]
    check(provider["minimum_header_bytes"] == 8 and provider["version_matches_supplied_size"] is True
          and declared == 60 and cap == provider["reply_version"] == PUBLIC.size,
          "unmeasured descriptor contract")
    check((client["dispatch_queue_offset"], client["tsd_offset"], client["return_to_kernel_offset"],
           client["mach_thread_self_offset"], client["joinable_offset_bits"],
           client["wq_quantum_expiry_offset"], client["unclassified_word_at_56"]) ==
          (160, 224, 40, 24, 392, 960, 1920), "registration fields")
    requested = int(client["required_if_positive"], 16)
    supplied = int(provider["positive_base_features"], 16)
    check(requested == REQUIRED and supplied == PROVIDED, "feature masks")
    return dict(public_packed_bytes=PUBLIC.size, transfer_limit=min(declared, cap),
                excluded_suffix_bytes=declared-cap, suffix_role=None,
                required_mask_covered=(requested & supplied == requested),
                syscall_result=None, runtime_callback_registered=None, initializer_completed=None,
                dispatch_queue_setup_completed=None, user_pages_read=False, el0_observed=False)


def review(media):
    client = user.review(media)
    provider = kernel.review()
    return dict(scope="26C5035r recovery and three frozen OPD2511 links, static syscall 366 only",
                client=client, kernel=provider, comparison=compare(client, provider["common_fields"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", required=True, type=Path, help="directory containing review-full.json")
    print(json.dumps(review(parser.parse_args().media), indent=2, sort_keys=True))
