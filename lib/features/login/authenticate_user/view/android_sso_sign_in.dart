import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:paperless_mobile/core/extensions/flutter_extensions.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/features/login/helper/sso_discovery.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/features/login/server_connection/model/header_entry.dart';
import 'package:paperless_mobile/generated/l10n/app_localizations.dart';
import 'package:paperless_mobile/helpers/message_helpers.dart';

class AndroidSsoSignIn extends StatefulWidget {
  final String serverUrl;
  final ClientCertificate? clientCertificate;
  final List<HeaderEntry>? additionalHeaders;
  final bool enabled;
  final ValueChanged<bool> onPendingChanged;
  final Future<void> Function(String token, ClientCertificate certificate)
  onSignedIn;

  const AndroidSsoSignIn({
    super.key,
    required this.serverUrl,
    this.clientCertificate,
    this.additionalHeaders,
    required this.enabled,
    required this.onPendingChanged,
    required this.onSignedIn,
  });

  @override
  State<AndroidSsoSignIn> createState() => _AndroidSsoSignInState();
}

class _AndroidSsoSignInState extends State<AndroidSsoSignIn> {
  bool _pending = false;
  Future<List<SsoProvider>>? _providers;

  @override
  void initState() {
    super.initState();
    _discover();
  }

  @override
  void didUpdateWidget(covariant AndroidSsoSignIn oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.serverUrl != widget.serverUrl ||
        oldWidget.clientCertificate != widget.clientCertificate ||
        oldWidget.additionalHeaders != widget.additionalHeaders) {
      _discover();
    }
  }

  void _discover() {
    _providers = httpsOrigin(widget.serverUrl) == null
        ? null
        : discoverSsoProviders(
            widget.serverUrl,
            widget.clientCertificate,
            widget.additionalHeaders,
          );
  }

  @override
  Widget build(BuildContext context) {
    if (_providers == null) return const SizedBox.shrink();
    final strings = S.of(context)!;
    final enabled = widget.enabled && !_pending;
    return FutureBuilder<List<SsoProvider>>(
      future: _providers,
      builder: (context, snapshot) {
        final providers = snapshot.connectionState == ConnectionState.done
            ? snapshot.data ?? const <SsoProvider>[]
            : const <SsoProvider>[];
        return Column(
          children: [
            for (final provider in providers)
              OutlinedButton.icon(
                onPressed: enabled ? () => _signIn(provider.path) : null,
                icon: const Icon(Icons.login),
                label: Text(strings.webLoginSignInWith(provider.name)),
              ),
            if (providers.isEmpty)
              OutlinedButton.icon(
                onPressed: enabled ? _signIn : null,
                icon: const Icon(Icons.language),
                label: Text(strings.signInOnPaperlessWebsite),
              ),
          ],
        );
      },
    ).padded();
  }

  Future<void> _signIn([String? providerPath]) async {
    final origin = httpsOrigin(widget.serverUrl)!;
    final discovery = _providers;
    final certificate = widget.clientCertificate;
    final strings = S.of(context)!;
    setState(() => _pending = true);
    widget.onPendingChanged(true);
    try {
      final token = await androidAuthentication
          .invokeMethod<String>('webLogin', {
            'server': widget.serverUrl,
            'providerPath': providerPath,
            'alias': certificate?.keyChainAlias,
            'keyChainOrigin': certificate?.trustedOrigin,
            'pkcs12': certificate?.bytes,
            'passphrase': certificate?.passphrase,
          });
      if (mounted && token != null && discovery == _providers) {
        await widget.onSignedIn(
          token,
          certificate?.copyWith(trustedOrigin: origin) ??
              ClientCertificate(trustedOrigin: origin),
        );
      }
    } on PlatformException catch (error) {
      if (!mounted) return;
      showSnackBar(context, switch (error.code) {
        'keychain_unavailable' ||
        'keychain_origin' => strings.androidCertificateUnavailable,
        'webview_update' => strings.webLoginUpdateWebView,
        _ => strings.webLoginFailed,
      });
    } finally {
      if (mounted) {
        setState(() => _pending = false);
        widget.onPendingChanged(false);
      }
    }
  }
}
