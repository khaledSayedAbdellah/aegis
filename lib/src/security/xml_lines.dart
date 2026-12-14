/// Where an element of an XML file or a key of a plist is written. A search for
/// its name could stop at a comment or at another element.
library;

import 'package:xml/xml.dart';
import 'package:xml/xml_events.dart';

import '../util.dart';

/// 1-based line of [element], parsed from [text], or of its [attribute] (the
/// local name, such as `allowBackup`) when it has one. Null when [element] is
/// not from [text].
int? xmlLine(String text, XmlElement element, [String? attribute]) {
  final tag = xmlStartTag(text, element);
  if (tag == null) return null;
  final (:start, :stop) = tag;
  final at = attribute == null
      ? null
      : RegExp('\\s(?:[\\w.\\-]+:)?${RegExp.escape(attribute)}\\s*=')
          .firstMatch(blankAttributeValues(text.substring(start, stop)));
  // The match starts at the space before the name, maybe a line break.
  return lineAt(text, start + (at == null ? 0 : at.start + 1));
}

/// Where the start tag of [element], parsed from [text], begins and ends. Null
/// when [element] is not from [text].
({int start, int stop})? xmlStartTag(String text, XmlElement element) {
  final index = element.document?.descendants
      .whereType<XmlElement>()
      .toList()
      .indexOf(element);
  if (index == null || index < 0) return null;
  // Elements start in document order, so the nth start tag is the nth element.
  final tag = parseEvents(text, withLocation: true)
      .whereType<XmlStartElementEvent>()
      .elementAtOrNull(index);
  final start = tag?.start, stop = tag?.stop;
  return start == null || stop == null ? null : (start: start, stop: stop);
}

/// Blanks attribute values, which can hold text that looks like an attribute.
/// The length stays, so an offset is the same place in [tag].
String blankAttributeValues(String tag) => tag.replaceAllMapped(
    RegExp('"[^"]*"|\'[^\']*\''), (m) => m[0]!.replaceAll(RegExp(r'\S'), '_'));

/// 1-based line of `<key>`[key]`</key>` in a plist's [text], or null.
int? plistKeyLine(String text, String key) => lineOfFirst(
    text.replaceAllMapped(RegExp(r'<!--[\s\S]*?-->'),
        (m) => m[0]!.replaceAll(RegExp(r'[^\n]'), ' ')),
    RegExp('<key>\\s*${RegExp.escape(key)}\\s*</key>'));
