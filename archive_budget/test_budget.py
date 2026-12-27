"""In-memory tests. No filesystem fixtures are created, moved or removed."""
from collections import Counter
from contextlib import nullcontext
from io import StringIO
import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from archive_budget import __main__ as budget
from archive_budget.__main__ import Entry, totals


class Accounting(unittest.TestCase):
    def test_padding(self):
        for size, record in ((0, 512), (1, 1024), (512, 1024), (513, 1536), (2**42, 2**42+512)):
            with self.subTest(size=size):
                data = totals(Counter([Entry(1, 2, size, False)]))
                self.assertEqual(data["logical_bytes"], size)
                self.assertEqual(data["regular_file_records_512_bytes"], record)
                self.assertEqual(data["kept_regular_file_records_512_bytes"], record)

    def test_hardlinks_and_temp_reference(self):
        data = totals(Counter({Entry(1, 2, 512, False): 2, Entry(1, 2, 512, True): 1,
                               Entry(1, 3, 256, True): 2}))
        self.assertEqual((data["files"], data["distinct_inodes"]), (5, 2))
        self.assertEqual((data["repeated_hardlink_paths"], data["repeated_hardlink_bytes"]), (3, 1280))
        self.assertEqual((data["temporary_candidate_paths"], data["temporary_candidate_bytes"]), (3, 1024))
        self.assertEqual((data["kept_logical_bytes"], data["kept_distinct_inode_bytes"]), (1024, 512))
        self.assertEqual(data["kept_regular_file_records_512_bytes"], 2048)

    def test_equal_sizes_do_not_reduce_budget(self):
        data = totals(Counter([Entry(1, 7, 10, False), Entry(2, 7, 10, False),
                               Entry(1, 8, 0, False), Entry(1, 9, 0, False)]))
        self.assertEqual(data["same_size_excess_inodes"], 1)
        self.assertEqual(data["same_size_excess_upper_bytes"], 10)
        self.assertEqual(data["repeated_hardlink_paths"], 0)
        self.assertEqual(data["distinct_inode_bytes"], 20)

    def test_cross_directory_links(self):
        entry = Entry(1, 2, 1024, False)
        snapshot = {"z": Counter([entry]), "a": Counter([entry]), "empty": Counter()}
        with patch.object(budget, "measure", return_value=snapshot) as observed:
            result = budget.report()
        self.assertEqual(observed.call_count, 2)
        self.assertEqual(list(result["directories"]), ["a", "empty", "z"])
        self.assertEqual(result["total"]["distinct_inode_bytes"], 1024)
        self.assertEqual(sum(row["distinct_inode_bytes"] for row in result["directories"].values()), 2048)
        self.assertEqual(result["directories"]["empty"]["files"], 0)

    def test_changing_directory(self):
        before = {"a": Counter([Entry(1, 2, 2, False)])}
        after = {"a": Counter([Entry(1, 3, 2, False)])}
        with patch.object(budget, "measure", side_effect=[before, after]), self.assertRaises(ValueError):
            budget.report()
        with self.assertRaises(ValueError):
            totals(Counter([Entry(1, 2, 20, False), Entry(1, 2, 21, True)]))

    def test_no_partial_output_on_error(self):
        out, err = StringIO(), StringIO()
        with patch.object(budget, "measure", side_effect=OSError("sensitive-subject")), \
             patch.object(budget.sys, "stdout", out), patch.object(budget.sys, "stderr", err):
            self.assertEqual(budget.main(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("sensitive-subject", err.getvalue())


class Scan(unittest.TestCase):
    @staticmethod
    def item(name, mode, ino, size=0):
        def metadata(*, follow_symlinks):
            if follow_symlinks:
                raise AssertionError("followed symlink")
            return SimpleNamespace(st_mode=mode, st_ino=ino, st_dev=1, st_size=size)
        return SimpleNamespace(name=name, stat=metadata)

    def inspect(self, entries):
        def open_directory(name, flags, *, dir_fd=None):
            self.assertEqual(flags & (os.O_DIRECTORY | os.O_NOFOLLOW), os.O_DIRECTORY | os.O_NOFOLLOW)
            if name == budget.ROOT and dir_fd is None:
                return 1
            item, = [item for item in entries[dir_fd] if item.name == name]
            info = item.stat(follow_symlinks=False)
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            return info.st_ino

        def metadata(fd):
            return SimpleNamespace(st_dev=1, st_ino=fd)

        with patch.object(budget.os, "open", open_directory), patch.object(budget.os, "fstat", metadata), \
             patch.object(budget.os, "scandir", lambda fd: nullcontext(entries[fd])), \
             patch.object(budget.os, "close") as closed:
            result = budget.measure()
        self.assertEqual(closed.call_count, len(entries))
        return result

    def test_regular_only_and_top_level_groups(self):
        entries = {
            1: [self.item("root.log", stat.S_IFREG, 10, 13), self.item("work", stat.S_IFDIR, 2),
                self.item("outside", stat.S_IFLNK, 11, 120), self.item("socket", stat.S_IFSOCK, 12)],
            2: [self.item("partial.TMP", stat.S_IFREG, 13, 11), self.item("check.log", stat.S_IFREG, 14, 7),
                self.item("__pycache__", stat.S_IFDIR, 3), self.item("pipeline", stat.S_IFIFO, 15)],
            3: [self.item("cached", stat.S_IFREG, 16, 2)],
        }
        result = self.inspect(entries)
        self.assertEqual(set(result), {".", "work"})
        self.assertEqual(totals(result["."])["logical_bytes"], 13)
        self.assertEqual(totals(result["work"])["logical_bytes"], 20)
        self.assertEqual(totals(result["work"])["temporary_candidate_bytes"], 13)

    def test_directory_cycle(self):
        with self.assertRaises(ValueError):
            self.inspect({1: [self.item("loop", stat.S_IFDIR, 1)]})


if __name__ == "__main__":
    unittest.main()
