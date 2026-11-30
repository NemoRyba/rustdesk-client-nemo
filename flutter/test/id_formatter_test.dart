import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';

// Field report 2026-11-30 (1.4.27): an ID pasted with a leading tab reached the server as
// "\t89229104" -> "ID does not exist". trimID must drop every kind of whitespace, as the
// Sciter UI does (index.tis createNewConnect: id.replace(/\s/g, "")).
void main() {
  group('trimID', () {
    test('removes a leading tab (copied from a table cell)', () {
      expect(trimID('\t89229104'), '89229104');
    });
    test('removes no-break spaces and the display grouping', () {
      expect(trimID(' 89 229 104 '), '89229104');
    });
    test('removes newlines and mixed whitespace', () {
      expect(trimID(' 352 069 946\r\n'), '352069946');
    });
    test('leaves a clean ID and relay suffixes alone', () {
      expect(trimID('528368428'), '528368428');
      expect(trimID('528368428/r'), '528368428/r');
      expect(trimID('528368428@server'), '528368428@server');
    });
  });
}
