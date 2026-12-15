/// Minimal ZIP reader for APK files (stored and deflated entries).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

class ZipEntry {
  ZipEntry(this.name, this.method, this.compressedSize, this.size,
      this.localHeaderOffset,
      {this.unixMode = 0});

  final String name;

  /// 0 = stored, 8 = deflate.
  final int method;
  final int compressedSize;
  final int size;
  final int localHeaderOffset;

  final int unixMode;
  bool get isSymlink => unixMode & 0xf000 == 0xa000;
  bool get executable => unixMode & 0x49 != 0;

  bool get isDirectory => name.endsWith('/');
}

class ZipReader {
  ZipReader(this.bytes) {
    _readCentralDirectory();
  }

  factory ZipReader.file(String path) =>
      ZipReader(File(path).readAsBytesSync());

  ZipReader._view(
      this.bytes, this.centralDirectoryOffset, Map<String, ZipEntry> entries) {
    this.entries.addAll(entries);
  }

  /// The same archive with entries renamed by [names] (old name -> new
  /// name). Entries not in [names] are left out.
  ZipReader renamed(Map<String, String> names) =>
      ZipReader._view(bytes, centralDirectoryOffset, {
        for (final e in names.entries)
          if (entries[e.key] case final entry?)
            e.value: ZipEntry(e.value, entry.method, entry.compressedSize,
                entry.size, entry.localHeaderOffset,
                unixMode: entry.unixMode)
      });

  final Uint8List bytes;
  late final ByteData _data = ByteData.sublistView(bytes);

  /// Entries by name, in central-directory order.
  final Map<String, ZipEntry> entries = {};

  /// Offset of the central directory. The APK Signing Block sits right
  /// before it.
  late final int centralDirectoryOffset;

  int _u16(int o) => _data.getUint16(o, Endian.little);
  int _u32(int o) => _data.getUint32(o, Endian.little);
  int _u64(int o) => _data.getUint64(o, Endian.little);

  void _readCentralDirectory() {
    if (bytes.length < 22) {
      throw const FormatException('Not a zip file (too small).');
    }
    final minPos = bytes.length > 65557 ? bytes.length - 65557 : 0;
    var eocd = -1;
    for (var i = bytes.length - 22; i >= minPos; i--) {
      if (bytes[i] == 0x50 &&
          bytes[i + 1] == 0x4b &&
          bytes[i + 2] == 0x05 &&
          bytes[i + 3] == 0x06) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) {
      throw const FormatException(
          'Not a zip file (no end of central directory).');
    }
    var count = _u16(eocd + 10);
    var offset = _u32(eocd + 16);
    // ZIP64: more than 65,535 entries, or a central directory past 4 GB.
    // The classic record then says 0xFFFF or 0xFFFFFFFF, and the real values
    // are in a ZIP64 end record that a locator right before it points to.
    if (count == 0xFFFF || offset == 0xFFFFFFFF || _u16(eocd + 8) == 0xFFFF) {
      final locator = eocd - 20;
      if (locator >= 0 && _u32(locator) == 0x07064b50) {
        final end = _u64(locator + 8);
        // A 64-bit value past 2^63 reads as negative.
        if (end < 0 || end + 56 > locator || _u32(end) != 0x06064b50) {
          throw const FormatException(
              'Corrupt zip64 end of central directory.');
        }
        count = _u64(end + 32);
        offset = _u64(end + 48);
      }
    }
    if (count < 0 || offset < 0 || offset > bytes.length) {
      throw const FormatException('Corrupt zip end of central directory.');
    }
    centralDirectoryOffset = offset;
    var p = centralDirectoryOffset;
    for (var i = 0; i < count; i++) {
      if (p + 46 > bytes.length || _u32(p) != 0x02014b50) {
        throw const FormatException('Corrupt zip central directory.');
      }
      final method = _u16(p + 10);
      var compressed = _u32(p + 20);
      var size = _u32(p + 24);
      final nameLen = _u16(p + 28);
      final extraLen = _u16(p + 30);
      final commentLen = _u16(p + 32);
      var local = _u32(p + 42);
      if (p + 46 + nameLen + extraLen + commentLen > bytes.length) {
        throw const FormatException('Truncated zip central directory entry.');
      }
      final name = utf8.decode(
          Uint8List.sublistView(bytes, p + 46, p + 46 + nameLen),
          allowMalformed: true);
      if (size == 0xFFFFFFFF ||
          compressed == 0xFFFFFFFF ||
          local == 0xFFFFFFFF) {
        // The ZIP64 extra field has the 64-bit values, in this order, of
        // only the fields that say 0xFFFFFFFF.
        final values = _zip64Extra(p + 46 + nameLen, extraLen);
        var k = 0;
        int next() => k < values.length
            ? values[k++]
            : throw FormatException('Missing zip64 field for $name.');
        if (size == 0xFFFFFFFF) size = next();
        if (compressed == 0xFFFFFFFF) compressed = next();
        if (local == 0xFFFFFFFF) local = next();
      }
      if (size < 0 || compressed < 0 || local < 0) {
        throw FormatException('Corrupt zip64 field for $name.');
      }
      if (entries.containsKey(name)) {
        throw const FormatException('Duplicate zip entry.');
      }
      entries[name] = ZipEntry(name, method, compressed, size, local,
          unixMode: _u16(p + 4) >> 8 == 3 ? _u16(p + 40) : 0);
      p += 46 + nameLen + extraLen + commentLen;
    }
    // A writer that counts entries in 16 bits without ZIP64 drops the rest
    // from its count. Reading only those would leave files unchecked.
    if (p + 4 <= bytes.length && _u32(p) == 0x02014b50) {
      throw const FormatException('The zip central directory has more entries '
          'than its end record says.');
    }
  }

  /// The 64-bit values of the ZIP64 extra field among the [length] bytes of
  /// extra fields at [start].
  List<int> _zip64Extra(int start, int length) {
    var at = start;
    final end = start + length;
    while (at + 4 <= end) {
      final id = _u16(at), size = _u16(at + 2);
      if (at + 4 + size > end) break;
      if (id == 0x0001) {
        return [for (var i = 0; i + 8 <= size; i += 8) _u64(at + 4 + i)];
      }
      at += 4 + size;
    }
    return const [];
  }

  bool contains(String name) => entries.containsKey(name);

  /// Decompressed content of [name], or null when missing.
  Uint8List? read(String name) {
    final e = entries[name];
    return e == null ? null : readEntry(e);
  }

  Uint8List readEntry(ZipEntry e, {int? maxBytes}) {
    if (maxBytes != null && e.size > maxBytes) {
      throw const FormatException('ZIP entry exceeds inspection limit.');
    }
    final h = e.localHeaderOffset;
    if (h + 30 > bytes.length || _u32(h) != 0x04034b50) {
      throw FormatException('Bad zip local header for ${e.name}.');
    }
    final start = h + 30 + _u16(h + 26) + _u16(h + 28);
    final end = start + e.compressedSize;
    if (end > bytes.length) {
      throw FormatException('Truncated zip entry ${e.name}.');
    }
    final raw = Uint8List.sublistView(bytes, start, end);
    switch (e.method) {
      case 0:
        if (raw.length != e.size || maxBytes != null && raw.length > maxBytes) {
          throw const FormatException('ZIP size mismatch.');
        }
        return raw;
      case 8:
        final sink = _LimitedZipSink(maxBytes ?? e.size);
        final decoder = ZLibDecoder(raw: true).startChunkedConversion(sink);
        decoder.add(raw);
        decoder.close();
        final result = sink.bytes.takeBytes();
        if (result.length != e.size) {
          throw const FormatException('ZIP size mismatch.');
        }
        return result;
      default:
        throw FormatException(
            'Unsupported compression method ${e.method} for ${e.name}.');
    }
  }
}

class _LimitedZipSink extends ByteConversionSinkBase {
  _LimitedZipSink(this.limit);
  final int limit;
  final bytes = BytesBuilder(copy: false);
  @override
  void add(List<int> chunk) {
    if (bytes.length + chunk.length > limit) {
      throw const FormatException('ZIP entry exceeds inspection limit.');
    }
    bytes.add(chunk);
  }

  @override
  void close() {}
}
