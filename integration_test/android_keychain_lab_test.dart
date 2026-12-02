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
import 'package:paperless_mobile/features/login/helper/sso_discovery.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';

// Use fixtures/android_keychain_lab_server.py and provide its three HTTPS
// addresses with --dart-define. Complete the detected Dex sign-in twice.
const _server = String.fromEnvironment('PAPERLESS_LAB_SERVER');
const _wrongHost = String.fromEnvironment('PAPERLESS_LAB_WRONG_HOST');
const _untrusted = String.fromEnvironment('PAPERLESS_LAB_UNTRUSTED');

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
      final providers = await discoverSsoProviders(_server, certificate, null);
      expect(providers, [(name: 'Dex SSO', path: '/accounts/oidc/dex/login/')]);

      Future<String?> webLogin() =>
          androidAuthentication.invokeMethod<String>('webLogin', {
            'server': _server,
            'providerPath': providers.single.path,
            'alias': alias,
            'keyChainOrigin': origin,
          });

      final token = await webLogin();
      expect(
        token != null,
        isTrue,
        reason: 'Complete sign-in in the lab WebView',
      );
      expect(
        await webLogin() == token,
        isTrue,
        reason: 'Reuse the same API token',
      );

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
      ).validateToken(token!);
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
}
