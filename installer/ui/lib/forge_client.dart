import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// Subiquity-style JSON-RPC client talking to the Rust `forge-daemon` backend over stdio.
class ForgeClient {
  Process? _proc;
  final _pending = <Completer<Map<String, dynamic>>>[];

  Future<void> start({String daemonBinary = 'target/debug/forge-daemon'}) async {
    _proc = await Process.start(daemonBinary, []);
    _proc!.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
      if (_pending.isNotEmpty) {
        final completer = _pending.removeAt(0);
        completer.complete(jsonDecode(line) as Map<String, dynamic>);
      }
    });
  }

  Future<Map<String, dynamic>> _call(Map<String, dynamic> req) {
    final c = Completer<Map<String, dynamic>>();
    _pending.add(c);
    _proc!.stdin.writeln(jsonEncode(req));
    return c.future;
  }

  Future<Map<String, dynamic>> probe() => _call({'op': 'probe'});
  Future<Map<String, dynamic>> profiles() => _call({'op': 'profiles'});
  Future<Map<String, dynamic>> validate(String toml) =>
      _call({'op': 'validate', 'toml': toml});
  Future<Map<String, dynamic>> build(String profile) =>
      _call({'op': 'build', 'profile': profile});

  void dispose() {
    _proc?.kill();
  }
}
