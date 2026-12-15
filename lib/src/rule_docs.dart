/// Links to the page of each built-in rule in doc/rules.
library;

const _pages =
    'https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/rules';

final _builtIn = RegExp(r'^AEG-[A-Z]\d+$');

/// The page that explains rule [id], in English or, with [lang] `ar`, in
/// Arabic. Null for a custom rule (`X-...`), which has no page.
String? ruleDocUrl(String id, [String lang = 'en']) {
  if (!_builtIn.hasMatch(id)) return null;
  return lang == 'ar' ? '$_pages/ar/$id.md' : '$_pages/$id.md';
}
