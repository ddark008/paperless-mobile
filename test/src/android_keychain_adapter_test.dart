import 'package:dio/dio.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:logger/logger.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/core/security/session_manager_impl.dart';
import 'package:paperless_mobile/core/service/connectivity_status_service.dart';
import 'package:paperless_mobile/features/logging/data/logger.dart';
import 'package:paperless_mobile/features/login/helper/android_certificate.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/features/login/model/reachability_status.dart';
import 'package:paperless_mobile/features/login/server_connection/model/header_entry.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('paperless_mobile/keychain_http');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const origin = 'https://paperless.example';

  test('legacy PFX credentials and KeyChain aliases round-trip separately', () {
    final legacy = ClientCertificate.fromJson({
      'filename': 'client.pfx',
      'bytes': 'AQID',
      'passphrase': 'fixture',
    });
    expect(legacy.bytes, [1, 2, 3]);
    expect(legacy.keyChainAlias, isNull);
    expect(ClientCertificate.fromJson(legacy.toJson()), legacy);

    final keyChain = ClientCertificate(
      keyChainAlias: 'android-alias',
      trustedOrigin: origin,
    );
    final stored = keyChain.toJson();
    expect(stored['bytes'], isNull);
    expect(stored['passphrase'], isNull);
    expect(ClientCertificate.fromJson(stored), keyChain);
  });

  test(
    'KeyChain transport rejects foreign destinations before invoking Android',
    () async {
      final adapter = AndroidKeyChainAdapter(
        alias: 'android-alias',
        origin: origin,
      );
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => calls.add(call),
      );
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      for (final address in [
        'https://paperless.example.invalid/api/profile/',
        'https://paperless.example:444/api/profile/',
        'https://user@paperless.example/api/profile/',
        'http://paperless.example/api/profile/',
      ]) {
        await expectLater(
          adapter.fetch(RequestOptions(path: address), null, null),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'keychain_origin',
            ),
          ),
        );
      }
      expect(calls, isEmpty);
    },
  );

  test('Dio streams native responses and closes the exchange', () async {
    final adapter = AndroidKeyChainAdapter(
      alias: 'android-alias',
      origin: origin,
    );
    final calls = <String>[];
    final chunks = [
      Uint8List.fromList([1, 2]),
      Uint8List.fromList([3]),
    ];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      switch (call.method) {
        case 'start':
          expect(call.arguments['origin'], origin);
          expect(call.arguments['alias'], 'android-alias');
          expect(call.arguments['url'], '$origin/api/documents/1/download/');
          return {
            'status': 200,
            'message': 'OK',
            'headers': {
              'content-type': ['application/octet-stream'],
            },
            'redirects': [],
            'redirect': false,
          };
        case 'read':
          return chunks.isEmpty ? null : chunks.removeAt(0);
        case 'close':
          return null;
      }
      throw StateError('Unexpected method ${call.method}');
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final dio = Dio(BaseOptions(baseUrl: origin))..httpClientAdapter = adapter;
    final response = await dio.get<List<int>>(
      '/api/documents/1/download/',
      options: Options(responseType: ResponseType.bytes),
    );
    expect(response.data, [1, 2, 3]);
    expect(calls, ['start', 'read', 'read', 'read', 'close']);
  });

  test('Android pulls a Dio upload one chunk at a time', () async {
    final adapter = AndroidKeyChainAdapter(
      alias: 'android-alias',
      origin: origin,
    );
    final uploaded = <int>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method != 'start') return null;
      expect(call.arguments['upload'], isTrue);
      while (true) {
        final request = channel.codec.encodeMethodCall(
          MethodCall('upload', call.arguments['id']),
        );
        final reply = await messenger.handlePlatformMessage(
          channel.name,
          request,
          null,
        );
        final chunk = channel.codec.decodeEnvelope(reply!) as Uint8List?;
        if (chunk == null) break;
        uploaded.addAll(chunk);
      }
      return {
        'status': 204,
        'message': 'No Content',
        'headers': <String, List<String>>{},
        'redirects': [],
        'redirect': false,
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final response = await adapter.fetch(
      RequestOptions(
        path: '$origin/api/documents/post_document/',
        method: 'POST',
      ),
      Stream.fromIterable([
        Uint8List.fromList([1, 2]),
        Uint8List.fromList([3]),
      ]),
      null,
    );
    await response.stream.drain<void>();
    expect(uploaded, [1, 2, 3]);
  });

  test('closing the adapter aborts an incomplete download', () async {
    final adapter = AndroidKeyChainAdapter(
      alias: 'android-alias',
      origin: origin,
    );
    messenger.setMockMethodCallHandler(channel, (call) async {
      return switch (call.method) {
        'start' => {
          'status': 200,
          'message': 'OK',
          'headers': <String, List<String>>{},
          'redirects': [],
          'redirect': false,
        },
        'read' => Uint8List.fromList([1, 2]),
        _ => null,
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final response = await adapter.fetch(
      RequestOptions(path: '$origin/api/documents/1/download/'),
      null,
      null,
    );
    await expectLater(
      response.stream.map((bytes) {
        adapter.close(force: true);
        return bytes;
      }),
      emitsInOrder([
        [1, 2],
        emitsError(
          isA<DioException>().having(
            (error) => error.type,
            'type',
            DioExceptionType.cancel,
          ),
        ),
      ]),
    );
  });

  test('auth token updates keep the adapter and reset clears the alias', () {
    final session = SessionManagerImpl()
      ..updateSettings(
        baseUrl: origin,
        clientCertificate: ClientCertificate(
          keyChainAlias: 'android-alias',
          trustedOrigin: origin,
        ),
      );
    final native = session.client.httpClientAdapter;
    expect(native, isA<AndroidKeyChainAdapter>());
    session.updateSettings(authToken: 'fixture');
    expect(session.client.httpClientAdapter, same(native));
    session.updateSettings(baseUrl: 'https://different.example');
    expect(session.client.httpClientAdapter, same(native));
    session.resetSettings();
    expect(
      session.client.httpClientAdapter,
      isNot(isA<AndroidKeyChainAdapter>()),
    );
    expect(session.client.options.headers, isEmpty);
    session.updateSettings(baseUrl: 'https://another-paperless.example');
    expect(session.client.options.baseUrl, 'https://another-paperless.example');
    expect(
      session.client.httpClientAdapter,
      isNot(isA<AndroidKeyChainAdapter>()),
    );
  });

  test(
    'KeyChain recovery keeps a new certificate only after a successful probe',
    () async {
      const authChannel = MethodChannel('paperless_mobile/android_auth');
      var pickerCalls = 0;
      messenger.setMockMethodCallHandler(authChannel, (call) async {
        expect(call.method, 'chooseKeyChain');
        expect(call.arguments, {'origin': origin, 'alias': 'old-alias'});
        pickerCalls++;
        return 'new-alias';
      });
      addTearDown(() => messenger.setMockMethodCallHandler(authChannel, null));
      final original = ClientCertificate(
        keyChainAlias: 'old-alias',
        trustedOrigin: origin,
      );

      for (final status in [
        ReachabilityStatus.reachable,
        ReachabilityStatus.notReachable,
      ]) {
        final connectivity = _KeyChainRecoveryProbe(status);
        final result = await checkServerWithKeyChainRecovery(
          connectivity,
          '$origin/paperless',
          original,
          null,
        );
        expect(result.status, status);
        expect(connectivity.aliases, ['old-alias', 'new-alias']);
        expect(
          result.certificate,
          status == ReachabilityStatus.reachable
              ? original.copyWith(keyChainAlias: 'new-alias')
              : original,
        );
      }
      expect(pickerCalls, 2);
    },
  );

  test(
    'web login requires verified HTTPS even without a client certificate',
    () {
      final session = SessionManagerImpl()
        ..updateSettings(
          baseUrl: origin,
          clientCertificate: ClientCertificate(trustedOrigin: origin),
        );
      final adapter =
          session.client.httpClientAdapter as AndroidKeyChainAdapter;
      expect(adapter.origin, origin);
      expect(adapter.alias, isNull);
      expect(adapter.pkcs12, isNull);
    },
  );

  test('the session delivers native TLS errors to the caller', () async {
    logger = Logger(level: Level.off);
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'start') throw PlatformException(code: 'tls_failed');
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final session = SessionManagerImpl()
      ..updateSettings(
        baseUrl: origin,
        clientCertificate: ClientCertificate(trustedOrigin: origin),
      );
    await expectLater(
      session.client.head('/api/schema/').timeout(const Duration(seconds: 2)),
      throwsA(
        isA<DioException>().having(
          (error) => (error.error as PlatformException).code,
          'platform error',
          'tls_failed',
        ),
      ),
    );
  });
}

class _KeyChainRecoveryProbe extends Fake implements ConnectivityStatusService {
  final ReachabilityStatus retryStatus;
  final aliases = <String?>[];

  _KeyChainRecoveryProbe(this.retryStatus);

  @override
  Future<ReachabilityStatus> isPaperlessServerReachable(
    String serverAddress, [
    ClientCertificate? clientCertificate,
    List<HeaderEntry>? additionalHeaders,
  ]) async {
    aliases.add(clientCertificate?.keyChainAlias);
    return aliases.length == 1
        ? ReachabilityStatus.keyChainUnavailable
        : retryStatus;
  }
}
