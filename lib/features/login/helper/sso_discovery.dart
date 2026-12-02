import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:html/parser.dart' as html;
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/features/login/server_connection/model/header_entry.dart';

typedef SsoProvider = ({String name, String path});

const _maxLoginPageBytes = 1024 * 1024;

Future<List<SsoProvider>> discoverSsoProviders(
  String serverUrl,
  ClientCertificate? certificate,
  List<HeaderEntry>? additionalHeaders,
) async {
  final origin = httpsOrigin(serverUrl);
  if (origin == null ||
      (certificate?.keyChainAlias != null &&
          certificate?.trustedOrigin != origin)) {
    return const [];
  }
  final loginPage = Uri.parse(
    '${serverUrl.replaceFirst(RegExp(r'/+$'), '')}/accounts/login/',
  );
  final dio =
      Dio(
          BaseOptions(
            responseType: ResponseType.stream,
            connectTimeout: const Duration(seconds: 5),
            receiveTimeout: const Duration(seconds: 5),
            followRedirects: true,
            maxRedirects: 4,
            validateStatus: (status) =>
                status != null && status >= 200 && status < 400,
            headers: {
              for (final header in additionalHeaders ?? const <HeaderEntry>[])
                if (header.enabled) header.key.trim(): header.value.trim(),
              'Accept': 'text/html',
            },
          ),
        )
        ..httpClientAdapter = AndroidKeyChainAdapter(
          origin: origin,
          alias: certificate?.keyChainAlias,
          pkcs12: certificate?.bytes,
          passphrase: certificate?.passphrase,
        );
  final cancelToken = CancelToken();
  final deadline = Timer(const Duration(seconds: 10), cancelToken.cancel);
  try {
    final response = await dio.getUri<ResponseBody>(
      loginPage,
      cancelToken: cancelToken,
    );
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in response.data!.stream) {
      if (bytes.length + chunk.length > _maxLoginPageBytes) {
        cancelToken.cancel();
        return const [];
      }
      bytes.add(chunk);
    }
    final page = utf8.decode(bytes.takeBytes(), allowMalformed: true);
    return parseSsoProviders(page, loginPage, response.realUri);
  } on DioException {
    return const [];
  } on PlatformException {
    return const [];
  } finally {
    deadline.cancel();
    dio.close(force: true);
  }
}

List<SsoProvider> parseSsoProviders(
  String page,
  Uri loginPage,
  Uri responsePage,
) {
  final origin = loginPage.origin;
  if (httpsOrigin(responsePage.toString()) != origin) return const [];

  final accountPath = loginPage.path.substring(
    0,
    loginPage.path.length - 'login/'.length,
  );
  final providerPath = RegExp(
    '^${RegExp.escape(accountPath)}(?:[a-zA-Z0-9_-]+/)?([a-zA-Z0-9_.-]+)/login/?\$',
  );
  final providers = <String, SsoProvider>{};
  for (final form in html.parse(page).querySelectorAll('form[action]')) {
    if (form.attributes['method']?.toLowerCase() != 'post') continue;
    final action = Uri.tryParse(form.attributes['action']!);
    if (action == null) continue;
    final target = responsePage.resolveUri(action);
    if (httpsOrigin(target.toString()) != origin) continue;
    final id = providerPath.firstMatch(target.path)?.group(1);
    if (id == null) continue;
    final label =
        form
            .querySelector('button')
            ?.text
            .replaceAll(RegExp(r'\s+'), ' ')
            .trim() ??
        '';
    providers.putIfAbsent(
      target.path,
      () => (name: label.isEmpty ? id : label, path: target.path),
    );
  }
  if (providers.isNotEmpty) return providers.values.toList();

  final id = providerPath.firstMatch(responsePage.path)?.group(1);
  return id == null ? const [] : [(name: id, path: responsePage.path)];
}
