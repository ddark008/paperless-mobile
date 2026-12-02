import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:paperless_mobile/features/login/helper/sso_discovery.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final login = Uri.parse('https://paperless.example/docs/accounts/login/');

  test('discovers same-origin forms and their rendered names', () {
    const page = '''
      <form method='POST' action='../oidc/dex/login/?process=login'>
        <button><span>Dex</span> &amp; Co</button>
      </form>
      <form method='post' action='/docs/accounts/oidc/dex/login/'>
        <button>Duplicate</button>
      </form>
      <form method='post' action='/docs/accounts/oidc/company/login/'>
        <button><span></span></button>
      </form>
      <form method='post' action='/docs/accounts/google/login/'>
        <button>Google
          Workspace</button>
      </form>
      <form method='post' action='https://outside.example/docs/accounts/oidc/no/login/'>
        <button>Foreign form</button>
      </form>
      <form action='/docs/accounts/oidc/get/login/'><button>GET form</button></form>
      <form method='post' action='/accounts/oidc/wrong-prefix/login/'></form>
    ''';
    expect(parseSsoProviders(page, login, login), [
      (name: 'Dex & Co', path: '/docs/accounts/oidc/dex/login/'),
      (name: 'company', path: '/docs/accounts/oidc/company/login/'),
      (name: 'Google Workspace', path: '/docs/accounts/google/login/'),
    ]);
  });

  test('recognizes a same-origin automatic redirect to a provider', () {
    final provider = login.resolve('../oidc/dex/login/');
    expect(parseSsoProviders('', login, provider), [
      (name: 'dex', path: '/docs/accounts/oidc/dex/login/'),
    ]);
  });

  test('keeps the fallback for a regular login page or a foreign response', () {
    expect(
      parseSsoProviders('<form><input name="password"></form>', login, login),
      isEmpty,
    );
    expect(
      parseSsoProviders(
        '',
        login,
        Uri.parse('https://outside.example/docs/accounts/oidc/dex/login/'),
      ),
      isEmpty,
    );
  });

  test('closes an oversized response before discovering providers', () async {
    const channel = MethodChannel('paperless_mobile/keychain_http');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final chunk = Uint8List(600 * 1024)
      ..setAll(
        0,
        '<form method="post" action="/accounts/oidc/dex/login/"></form>'
            .codeUnits,
      );
    var reads = 0;
    var closed = false;
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'start':
          return {
            'status': 200,
            'message': 'OK',
            'headers': <String, List<String>>{},
            'redirects': [],
            'redirect': false,
          };
        case 'read':
          return reads++ < 2 ? chunk : null;
        case 'close':
          closed = true;
          return null;
      }
      throw StateError('Unexpected method ${call.method}');
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    expect(await discoverSsoProviders(login.origin, null, null), isEmpty);
    expect(closed, isTrue);
  });
}
