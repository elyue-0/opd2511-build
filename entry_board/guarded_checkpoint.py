"""Replay the sealed D6681808 service boundary and its independent rebuild."""
import json
import sys

from entry_board import checkpoint as original
from entry_board.checkpoint import OUT, MACH, KERNEL

SOURCE = OUT/"run-vGojFqqA"
COPY = OUT/"run-W7Phipb9"
CAPTURE = SOURCE/"vm-ywmdxtsu"
MANIFEST = "2ce34f7c7f83c7399c6f0744800647e58f9c52efbefdca8209110134ee3a452e"
COPIED = "d274a17d2301900922bda54a0842ac3028d6d22870c1854b505bf3f0a47abbaf"
BOARD = "ee079b5e8fc18eda8e33122682ad1774ac8f41c2e7863678dfe0fef38bc68192"
VIRTUAL = "b7de6516224dc680f7f647dda349e70d5ce543926ae07681c5484fc878563258"
WITNESS = "03f9ce774e12701f1a00540743afd819c9406d0cffc71d00071f9f40a553ee82"


def witness(path):
    original.sealed_capture(path, 79, WITNESS)


def main():
    result = original.replay_checkpoint(sys.modules[__name__])
    gate = result["observation"]["service_boundary"]
    original.check(gate["same_key_and_descriptors"] and gate["retained_to_first_cpu"] and
                   gate["descriptors"] == 77 and min(gate["service_stack_free_bytes"].values()) == 163600,
                   "guarded replay boundary")
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
