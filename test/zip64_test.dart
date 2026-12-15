import 'dart:convert';
import 'dart:typed_data';

import 'package:aegis/src/binary/zip.dart';
import 'package:archive/archive.dart';
import 'package:test/test.dart';

/// A stored entry [name] holding [data], with 64-bit sizes and offset in a
/// ZIP64 extra field, and ZIP64 end records. Every 32-bit field that can
/// move to ZIP64 says 0xFFFFFFFF, every 16-bit count 0xFFFF.
Uint8List zip64Archive(String name, List<int> data) {
  final out = BytesBuilder();
  final b = ByteData(64);
  void u16(int v) =>
      out.add((b..setUint16(0, v, Endian.little)).buffer.asUint8List(0, 2));
  void u32(int v) =>
      out.add((b..setUint32(0, v, Endian.little)).buffer.asUint8List(0, 4));
  void u64(int v) =>
      out.add((b..setUint64(0, v, Endian.little)).buffer.asUint8List(0, 8));
  final nameBytes = utf8.encode(name);

  // Local header.
  u32(0x04034b50);
  u16(45);
  u16(0);
  u16(0);
  u32(0);
  u32(0);
  u32(0xFFFFFFFF);
  u32(0xFFFFFFFF);
  u16(nameBytes.length);
  u16(20);
  out.add(nameBytes);
  u16(1);
  u16(16);
  u64(data.length);
  u64(data.length);
  out.add(data);

  // Central directory.
  final cd = out.length;
  u32(0x02014b50);
  u16(45);
  u16(45);
  u16(0);
  u16(0);
  u32(0);
  u32(0);
  u32(0xFFFFFFFF);
  u32(0xFFFFFFFF);
  u16(nameBytes.length);
  u16(28);
  u16(0);
  u16(0);
  u16(0);
  u32(0);
  u32(0xFFFFFFFF);
  out.add(nameBytes);
  u16(1);
  u16(24);
  u64(data.length);
  u64(data.length);
  u64(0);
  final cdSize = out.length - cd;

  // ZIP64 end of central directory, its locator, and the classic end.
  final end64 = out.length;
  u32(0x06064b50);
  u64(44);
  u16(45);
  u16(45);
  u32(0);
  u32(0);
  u64(1);
  u64(1);
  u64(cdSize);
  u64(cd);
  u32(0x07064b50);
  u32(0);
  u64(end64);
  u32(1);
  u32(0x06054b50);
  u16(0xFFFF);
  u16(0xFFFF);
  u16(0xFFFF);
  u16(0xFFFF);
  u32(0xFFFFFFFF);
  u32(0xFFFFFFFF);
  u16(0);
  return out.toBytes();
}

void main() {
  test('every entry of an archive with more than 65,535 is read', () {
    const count = 70000;
    final archive = Archive();
    for (var i = 0; i < count; i++) {
      archive.addFile(ArchiveFile.bytes('f/$i', [i % 256]));
    }
    final zip = ZipReader(Uint8List.fromList(ZipEncoder().encode(archive)));
    expect(zip.entries, hasLength(count));
    expect(zip.read('f/69999'), [69999 % 256]);
  });

  test('sizes and offsets in a ZIP64 extra field are read', () {
    final zip = ZipReader(zip64Archive('a.txt', utf8.encode('hello')));
    expect(zip.entries.keys, ['a.txt']);
    final entry = zip.entries['a.txt']!;
    expect(
        (entry.size, entry.compressedSize, entry.localHeaderOffset), (5, 5, 0));
    expect(utf8.decode(zip.read('a.txt')!), 'hello');
  });

  test('an end record that counts fewer entries than there are is an error',
      () {
    final archive = Archive();
    for (final name in ['a', 'b', 'c']) {
      archive.addFile(ArchiveFile.bytes(name, [1]));
    }
    final bytes = Uint8List.fromList(ZipEncoder().encode(archive));
    final end = bytes.length - 22;
    ByteData.sublistView(bytes)
      ..setUint16(end + 8, 2, Endian.little)
      ..setUint16(end + 10, 2, Endian.little);
    expect(
        () => ZipReader(bytes),
        throwsA(isA<FormatException>()
            .having((e) => e.message, 'message', contains('more entries'))));
  });

  test('a ZIP64 record that points outside the file is an error', () {
    final bytes = zip64Archive('a.txt', [1, 2, 3]);
    // The locator's offset of the ZIP64 end record.
    ByteData.sublistView(bytes)
        .setUint64(bytes.length - 22 - 20 + 8, 1 << 40, Endian.little);
    expect(() => ZipReader(bytes), throwsFormatException);
  });
}
