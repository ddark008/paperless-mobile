import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:paperless_mobile/features/login/authenticate_user/view/android_sso_sign_in.dart';
import 'package:paperless_mobile/features/login/helper/sso_discovery.dart';
import 'package:paperless_mobile/generated/l10n/app_localizations.dart';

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

  testWidgets('discards a WebView token when the server changes', (
    tester,
  ) async {
    const auth = MethodChannel('paperless_mobile/android_auth');
    const transport = MethodChannel('paperless_mobile/keychain_http');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final webView = Completer<String>();
    final pending = <bool>[];
    final tokens = <String>[];
    messenger.setMockMethodCallHandler(transport, (call) async {
      if (call.method == 'start') throw PlatformException(code: 'tls_failed');
      return null;
    });
    messenger.setMockMethodCallHandler(auth, (call) {
      expect(call.method, 'webLogin');
      expect(call.arguments['server'], login.origin);
      return webView.future;
    });
    addTearDown(() {
      messenger.setMockMethodCallHandler(auth, null);
      messenger.setMockMethodCallHandler(transport, null);
    });

    Widget app(String server) => MaterialApp(
      locale: const Locale('en'),
      localizationsDelegates: S.localizationsDelegates,
      supportedLocales: S.supportedLocales,
      home: Scaffold(
        body: AndroidSsoSignIn(
          serverUrl: server,
          enabled: true,
          onPendingChanged: pending.add,
          onSignedIn: (token, _) async => tokens.add(token),
        ),
      ),
    );

    final fallback = find.text('Sign in on the Paperless website');
    await tester.pumpWidget(app(login.origin));
    await tester.tap(fallback);
    await tester.pumpWidget(app('http://another.example'));
    webView.complete('fixture-token');
    await tester.pumpAndSettle();

    expect(tokens, isEmpty);
    expect(pending, [true, false]);
    expect(fallback, findsNothing);
  });
}
