import 'dart:io';

import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';

HttpClientAdapter? createClientCertificateAdapter(
  ClientCertificate? certificate,
) {
  if (certificate == null) return null;
  if (certificate.keyChainAlias != null || certificate.trustedOrigin != null) {
    return AndroidKeyChainAdapter(
      alias: certificate.keyChainAlias,
      origin: certificate.trustedOrigin,
      pkcs12: certificate.bytes,
      passphrase: certificate.passphrase,
    );
  }

  final bytes = certificate.bytes!;
  final context = SecurityContext()
    ..usePrivateKeyBytes(bytes, password: certificate.passphrase)
    ..useCertificateChainBytes(bytes, password: certificate.passphrase)
    ..setTrustedCertificatesBytes(bytes, password: certificate.passphrase);
  return IOHttpClientAdapter()
    ..createHttpClient = () =>
        HttpClient(context: context)
          ..badCertificateCallback = (cert, host, port) => true;
}
