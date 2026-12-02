import 'package:flutter/services.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/core/service/connectivity_status_service.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/features/login/model/reachability_status.dart';
import 'package:paperless_mobile/features/login/server_connection/model/header_entry.dart';

Future<ClientCertificate?> selectAndroidCertificate(
  String? serverUrl, {
  String? previousAlias,
}) async {
  final origin = httpsOrigin(serverUrl);
  if (origin == null) throw PlatformException(code: 'keychain_origin');
  final alias = await chooseKeyChain(origin, previousAlias: previousAlias);
  return alias == null
      ? null
      : ClientCertificate(keyChainAlias: alias, trustedOrigin: origin);
}

Future<({ReachabilityStatus status, ClientCertificate? certificate})>
checkServerWithKeyChainRecovery(
  ConnectivityStatusService connectivity,
  String serverUrl,
  ClientCertificate? certificate,
  List<HeaderEntry>? headers,
) async {
  final status = await connectivity.isPaperlessServerReachable(
    serverUrl,
    certificate,
    headers,
  );
  final initial = (status: status, certificate: certificate);
  if (status != ReachabilityStatus.keyChainUnavailable ||
      certificate?.keyChainAlias == null) {
    return initial;
  }

  final ClientCertificate? replacement;
  try {
    replacement = await selectAndroidCertificate(
      serverUrl,
      previousAlias: certificate!.keyChainAlias,
    );
  } on PlatformException {
    return initial;
  }
  if (replacement == null) return initial;

  final retry = await connectivity.isPaperlessServerReachable(
    serverUrl,
    replacement,
    headers,
  );
  return (
    status: retry,
    certificate: retry == ReachabilityStatus.reachable
        ? replacement
        : certificate,
  );
}
