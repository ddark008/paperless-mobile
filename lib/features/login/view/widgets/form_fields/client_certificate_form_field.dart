import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_form_builder/flutter_form_builder.dart';
import 'package:paperless_mobile/core/extensions/flutter_extensions.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/generated/l10n/app_localizations.dart';
import 'package:paperless_mobile/helpers/message_helpers.dart';
import 'package:path/path.dart' as p;
import 'obscured_input_text_form_field.dart';

class ClientCertificateFormField extends StatefulWidget {
  static const fkClientCertificate = 'clientCertificate';

  final ClientCertificate? initialValue;
  final String? Function()? serverAddress;

  final ValueChanged<ClientCertificate?>? onChanged;
  const ClientCertificateFormField({
    super.key,
    this.onChanged,
    this.initialValue,
    this.serverAddress,
  });

  @override
  State<ClientCertificateFormField> createState() =>
      _ClientCertificateFormFieldState();
}

class _ClientCertificateFormFieldState extends State<ClientCertificateFormField>
    with AutomaticKeepAliveClientMixin {
  @override
  Widget build(BuildContext context) {
    super.build(context);
    return FormBuilderField<ClientCertificate?>(
      key: const ValueKey('login-client-cert'),
      name: ClientCertificateFormField.fkClientCertificate,
      onChanged: widget.onChanged,
      initialValue: widget.initialValue,
      builder: (field) {
        final theme = Theme.of(
          context,
        ).copyWith(dividerColor: Colors.transparent);
        return Theme(
          data: theme,
          child: ExpansionTile(
            title: Text(S.of(context)!.clientcertificate),
            subtitle: Text(S.of(context)!.configureMutualTLSAuthentication),
            children: [
              InputDecorator(
                decoration: InputDecoration(
                  errorText: field.errorText,
                  border: InputBorder.none,
                ),
                child: Column(
                  children: [
                    Wrap(
                      spacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        ElevatedButton(
                          onPressed: () => _onSelectFile(field),
                          child: Text(S.of(context)!.selectFile),
                        ),
                        if (Platform.isAndroid && widget.serverAddress != null)
                          ElevatedButton(
                            onPressed: () => _selectKeyChain(field),
                            child: Text(
                              S.of(context)!.selectAndroidCertificate,
                            ),
                          ),
                        if (field.value != null)
                          IconButton(
                            tooltip: S.of(context)!.remove,
                            icon: const Icon(Icons.close),
                            onPressed: () => field.didChange(null),
                          ),
                      ],
                    ).padded(8),
                    if (field.value case final certificate?)
                      Text(
                        certificate.keyChainAlias ?? certificate.filename ?? '',
                        overflow: TextOverflow.ellipsis,
                      ),
                    if (field.value?.filename != null) ...[
                      ObscuredInputTextFormField(
                        key: const ValueKey('login-client-cert-passphrase'),
                        initialValue: field.value?.passphrase,
                        onChanged: (value) => field.didChange(
                          field.value?.copyWith(passphrase: value),
                        ),
                        label: S.of(context)!.passphrase,
                      ).padded(),
                    ],
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }

  Future<void> _onSelectFile(FormFieldState<ClientCertificate?> field) async {
    final result = await FilePicker.platform.pickFiles(allowMultiple: false);
    if (result == null || result.files.single.path == null) {
      return;
    }
    final path = result.files.single.path!;
    if (p.extension(path) != '.pfx') {
      if (mounted) {
        showSnackBar(context, S.of(context)!.invalidCertificateFormat);
      }
      return;
    }
    File file = File(path);
    final bytes = await file.readAsBytes();

    final changedValue = ClientCertificate(
      bytes: bytes,
      filename: p.basename(path),
    );
    if (field.mounted) field.didChange(changedValue);
  }

  Future<void> _selectKeyChain(FormFieldState<ClientCertificate?> field) async {
    final origin = httpsOrigin(widget.serverAddress!());
    if (origin == null) {
      showSnackBar(context, S.of(context)!.androidCertificateRequiresHttps);
      return;
    }
    try {
      final alias = await chooseKeyChain(
        origin,
        previousAlias: field.value?.keyChainAlias,
      );
      if (alias != null && field.mounted) {
        field.didChange(
          ClientCertificate(keyChainAlias: alias, trustedOrigin: origin),
        );
      }
    } on PlatformException {
      if (mounted) {
        showSnackBar(context, S.of(context)!.androidCertificateUnavailable);
      }
    }
  }

  @override
  bool get wantKeepAlive => true;
}
