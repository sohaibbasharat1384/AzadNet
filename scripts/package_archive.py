"""Debian-compatible tar writers and validation of the raw tar headers.

Python defaults to PAX, but dpkg's documented tar subset accepts GNU long names
instead. A normal tarfile iteration consumes PAX headers silently, so audit the
raw stream as well as its decoded file inventory.
"""
import gzip
import tarfile
from pathlib import Path


def open_package_tar(*args, **kwargs):
    return tarfile.open(*args, format=tarfile.GNU_FORMAT, **kwargs)


def mode_for(name):
    if name.endswith('chrome-sandbox'):
        return 0o4755
    if Path(name).name in ('azadnet', 'mihomo', 'windscribe-tunnel',
                           'chrome_crashpad_handler', 'run-azadnet.sh', 'enable-tun.sh'):
        return 0o755
    return 0o644


def add_file(tar, file, arcname):
    info = tar.gettarinfo(str(file), arcname)
    info.uid = info.gid = 0
    info.uname = info.gname = 'root'
    info.mtime = 0
    info.mode = 0o755 if file.is_dir() else mode_for(arcname)
    if file.is_file():
        with file.open('rb') as handle:
            tar.addfile(info, handle)
    else:
        tar.addfile(info)


def validate_tar_headers(fileobj):
    """Read a gzip tar without hiding extension records from the validation."""
    counts = {}
    allowed = {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE,
               tarfile.LNKTYPE, tarfile.SYMTYPE,
               tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK}
    with gzip.GzipFile(fileobj=fileobj, mode='rb') as stream:
        while True:
            header = stream.read(512)
            if len(header) != 512:
                raise ValueError('Truncated tar header')
            if header == bytes(512):
                if stream.read(512) != bytes(512):
                    raise ValueError('Invalid tar end marker')
                # Read through the gzip trailer to also verify its CRC.
                while chunk := stream.read(1024 * 1024):
                    if any(chunk):
                        raise ValueError('Unexpected data after tar end marker')
                break
            info = tarfile.TarInfo.frombuf(header, 'utf-8', 'surrogateescape')
            if info.type not in allowed:
                raise ValueError(f'Unsupported Debian tar header type: {info.type!r}')
            counts[info.type.decode('ascii')] = counts.get(info.type.decode('ascii'), 0) + 1
            remaining = (info.size + 511) // 512 * 512
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError('Truncated tar payload')
                remaining -= len(chunk)
    return counts
