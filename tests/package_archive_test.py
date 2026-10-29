"""Run: python -m unittest discover -s tests -p package_archive_test.py"""
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from package_archive import add_file, open_package_tar, validate_tar_headers


class DebianArchiveTest(unittest.TestCase):
    def test_long_dependency_license_paths_roundtrip_without_pax(self):
        names = [
            './opt/azadnet/licenses/Windscribe-Tunnel-dependencies/github.com_inconshreveable_mousetrap@v1.1.0/LICENSE',
            './opt/azadnet/licenses/Windscribe-Tunnel-dependencies/github.com_refraction-networking_utls@v1.8.2/LICENSE',
        ]
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'license'
            file.write_bytes(b'fixture license')
            out = io.BytesIO()
            with open_package_tar(fileobj=out, mode='w:gz') as archive:
                for name in names:
                    add_file(archive, file, name)
            counts = validate_tar_headers(io.BytesIO(out.getvalue()))
            self.assertEqual(counts.get('L'), 2)
            self.assertNotIn('x', counts)
            with tarfile.open(fileobj=io.BytesIO(out.getvalue())) as archive:
                self.assertEqual(archive.getnames(), names)
                for member in archive:
                    self.assertEqual(archive.extractfile(member).read(), b'fixture license')
                    self.assertEqual((member.uid, member.gid, member.mtime, member.mode), (0, 0, 0, 0o644))

    def test_audit_rejects_the_original_pax_failure(self):
        for kind in ('path', 'mtime'):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode='w:gz', format=tarfile.PAX_FORMAT) as archive:
                entry = tarfile.TarInfo('x' * 110 if kind == 'path' else 'file')
                if kind == 'mtime':
                    entry.mtime = 0.25
                archive.addfile(entry)
            with self.assertRaisesRegex(ValueError, "header type: b'x'"):
                validate_tar_headers(io.BytesIO(out.getvalue()))

    def test_special_executable_modes_survive(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'binary'
            file.write_bytes(b'fixture')
            out = io.BytesIO()
            with open_package_tar(fileobj=out, mode='w:gz') as archive:
                for name in ('chrome-sandbox', 'mihomo', 'enable-tun.sh', 'regular.txt'):
                    add_file(archive, file, './opt/azadnet/' + name)
            validate_tar_headers(io.BytesIO(out.getvalue()))
            with tarfile.open(fileobj=io.BytesIO(out.getvalue())) as archive:
                self.assertEqual([i.mode for i in archive], [0o4755, 0o755, 0o755, 0o644])

    def test_truncated_gzip_is_rejected(self):
        out = io.BytesIO()
        with open_package_tar(fileobj=out, mode='w:gz') as archive:
            archive.addfile(tarfile.TarInfo('file'))
        with self.assertRaises((EOFError, OSError, ValueError)):
            validate_tar_headers(io.BytesIO(out.getvalue()[:-8]))


if __name__ == '__main__':
    unittest.main()
