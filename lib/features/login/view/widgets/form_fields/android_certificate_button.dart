import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:paperless_mobile/features/login/helper/android_certificate.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/generated/l10n/app_localizations.dart';
import 'package:paperless_mobile/helpers/message_helpers.dart';

class AndroidCertificateButton extends StatelessWidget {
  final String? Function() serverAddress;
  final String? previousAlias;
  final ValueChanged<ClientCertificate> onSelected;

  const AndroidCertificateButton({
    super.key,
    required this.serverAddress,
    this.previousAlias,
    required this.onSelected,
  });

  @override
  Widget build(BuildContext context) {
    return ElevatedButton(
      onPressed: () async {
        try {
          final certificate = await selectAndroidCertificate(
            serverAddress(),
            previousAlias: previousAlias,
          );
          if (context.mounted && certificate != null) onSelected(certificate);
        } on PlatformException catch (error) {
          if (context.mounted) {
            final strings = S.of(context)!;
            showSnackBar(
              context,
              error.code == 'keychain_origin'
                  ? strings.androidCertificateRequiresHttps
                  : strings.androidCertificateUnavailable,
            );
          }
        }
      },
      child: Text(S.of(context)!.selectAndroidCertificate),
    );
  }
}
