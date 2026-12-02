import 'dart:async';
import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:logger/logger.dart';
import 'package:paperless_mobile/api/paperless_api.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/core/security/session_manager_impl.dart';
import 'package:paperless_mobile/features/logging/data/logger.dart';
import 'package:paperless_mobile/features/login/authenticate_user/cubit/authenticate_user_cubit.dart';
import 'package:paperless_mobile/features/login/authenticate_user/model/authentication_credentials.dart';
import 'package:paperless_mobile/features/login/authenticate_user/view/android_sso_sign_in.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/generated/l10n/app_localizations.dart';

// Use fixtures/android_keychain_lab_server.py and provide its three HTTPS
// addresses with --dart-define. Complete the detected Dex sign-in twice.
// Set PAPERLESS_LAB_PFX to the base64-encoded lab client.pfx for password login.
// PAPERLESS_LAB_PASSWORD_SERVER checks password login without a certificate.
const _server = String.fromEnvironment('PAPERLESS_LAB_SERVER');
const _wrongHost = String.fromEnvironment('PAPERLESS_LAB_WRONG_HOST');
const _untrusted = String.fromEnvironment('PAPERLESS_LAB_UNTRUSTED');
const _pfx = String.fromEnvironment('PAPERLESS_LAB_PFX');
const _passwordServer = String.fromEnvironment('PAPERLESS_LAB_PASSWORD_SERVER');

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'Android KeyChain and WebView sign-in against the TLS lab',
    (tester) async {
      logger = Logger(level: Level.off);
      await tester.pumpWidget(
        const MaterialApp(home: Scaffold(body: Text('Android KeyChain lab'))),
      );
      final origin = httpsOrigin(_server)!;
      final alias = await chooseKeyChain(origin);
      expect(alias != null, isTrue, reason: 'Select the lab certificate');
      final certificate = ClientCertificate(
        keyChainAlias: alias,
        trustedOrigin: origin,
      );
      late Completer<String> signIn;
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: S.localizationsDelegates,
          supportedLocales: S.supportedLocales,
          home: Scaffold(
            body: AndroidSsoSignIn(
              serverUrl: _server,
              clientCertificate: certificate,
              enabled: true,
              onPendingChanged: (_) {},
              onSignedIn: (token, verifiedCertificate) async {
                expect(verifiedCertificate, certificate);
                signIn.complete(token);
              },
            ),
          ),
        ),
      );
      final button = find.text('Sign in with Dex SSO');
      final discovery = Stopwatch()..start();
      while (button.evaluate().isEmpty && discovery.elapsed.inSeconds < 12) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(button, findsOneWidget);

      Future<String> webLogin() async {
        signIn = Completer<String>();
        await tester.tap(button);
        await tester.pump();
        final token = await signIn.future.timeout(const Duration(seconds: 45));
        await tester.pumpAndSettle();
        return token;
      }

      final token = await webLogin();
      expect(await webLogin(), token, reason: 'Reuse the same API token');

      SessionManagerImpl sessionFor(String server) =>
          SessionManagerImpl()..updateSettings(
            baseUrl: server,
            clientCertificate: ClientCertificate(
              keyChainAlias: alias,
              trustedOrigin: httpsOrigin(server),
            ),
          );

      final session = sessionFor(_server);
      expect((await session.client.head('/api/schema/')).statusCode, 200);
      final valid = await PaperlessAuthenticationApiImpl(
        session.client,
      ).validateToken(token);
      expect(valid.value, isTrue);
      session.updateSettings(authToken: token);
      final documents = PaperlessDocumentsApiImpl(session.client);
      expect((await documents.getPreview(1)).length, 1200000);
      expect((await documents.downloadDocument(1)).length, 1200000);
      expect(
        await documents.create(Uint8List(210000), filename: 'fixture.pdf'),
        'fixture-task',
      );
      expect(
        (await session.client.get<List<int>>(
          '/api/documents/1/redirect/',
          options: Options(responseType: ResponseType.bytes),
        )).data?.length,
        1200000,
      );
      expect(
        (await session.client.get<void>(
          '/api/documents/1/external/',
          options: Options(validateStatus: (status) => status == 302),
        )).statusCode,
        302,
      );
      for (final server in [_wrongHost, _untrusted]) {
        await expectLater(
          sessionFor(server).client.head('/api/schema/'),
          throwsA(
            isA<DioException>().having(
              (error) => (error.error as PlatformException).code,
              'platform error',
              'tls_failed',
            ),
          ),
        );
      }
    },
    skip: [_server, _wrongHost, _untrusted].any((value) => value.isEmpty),
  );

  for (final (name, server, usePfx) in [
    ('password login without a client certificate', _passwordServer, false),
    ('password login with the lab PFX certificate', _server, true),
  ]) {
    testWidgets(name, (tester) async {
      logger = Logger(level: Level.off);
      final auth = AuthenticateUserCubit();
      addTearDown(auth.close);
      await auth.login(
        serverUrl: server,
        credentials: const AuthenticationCredentials.password(
          username: 'lab',
          password: 'synthetic',
        ),
        clientCertificate: usePfx
            ? ClientCertificate(
                bytes: base64Decode(_pfx),
                filename: 'client.pfx',
                passphrase: 'fixture450',
              )
            : null,
      );
      expect(auth.state, isA<AuthenticateUserSuccess>());
    }, skip: server.isEmpty || (usePfx && _pfx.isEmpty));
  }
}
