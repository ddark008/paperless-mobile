import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:flutter_form_builder/flutter_form_builder.dart';
import 'package:go_router/go_router.dart';
import 'package:paperless_mobile/core/extensions/flutter_extensions.dart';
import 'package:paperless_mobile/core/security/android_keychain_adapter.dart';
import 'package:paperless_mobile/core/widgets/app_logs_footer_widget.dart';
import 'package:paperless_mobile/features/login/authenticate_user/cubit/authenticate_user_cubit.dart';
import 'package:paperless_mobile/features/login/authenticate_user/model/authentication_credentials.dart';
import 'package:paperless_mobile/features/login/helper/guard_unsupported_api_version.dart';
import 'package:paperless_mobile/features/login/helper/sso_discovery.dart';
import 'package:paperless_mobile/features/login/model/client_certificate.dart';
import 'package:paperless_mobile/features/login/server_connection/model/header_entry.dart';
import 'package:paperless_mobile/features/login/view/widgets/form_fields/authentication_credentials_form_field.dart';
import 'package:paperless_mobile/generated/assets.gen.dart';
import 'package:paperless_mobile/generated/l10n/app_localizations.dart';
import 'package:paperless_mobile/helpers/message_helpers.dart';
import 'package:paperless_mobile/routing/routes/auth_route.dart';

class AuthenticateUserPage extends StatefulWidget {
  final String serverUrl;
  final ClientCertificate? clientCertificate;
  final List<HeaderEntry>? additionalHeaders;
  final AuthenticationCredentials? initialCredentials;

  const AuthenticateUserPage({
    super.key,
    required this.serverUrl,
    this.initialCredentials,
    this.clientCertificate,
    this.additionalHeaders,
  });
  @override
  State<AuthenticateUserPage> createState() => _AuthenticateUserPageState();
}

class _AuthenticateUserPageState extends State<AuthenticateUserPage> {
  final _formKey = GlobalKey<FormBuilderState>();
  bool _webLoginPending = false;
  Future<List<SsoProvider>>? _ssoProviders;

  @override
  void initState() {
    super.initState();
    _discoverSso();
  }

  @override
  void didUpdateWidget(covariant AuthenticateUserPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.serverUrl != widget.serverUrl ||
        oldWidget.clientCertificate != widget.clientCertificate ||
        oldWidget.additionalHeaders != widget.additionalHeaders) {
      _discoverSso();
    }
  }

  void _discoverSso() {
    _ssoProviders = Platform.isAndroid && httpsOrigin(widget.serverUrl) != null
        ? discoverSsoProviders(
            widget.serverUrl,
            widget.clientCertificate,
            widget.additionalHeaders,
          )
        : null;
  }

  @override
  Widget build(BuildContext context) {
    return BlocListener<AuthenticateUserCubit, AuthenticateUserState>(
      listener: (context, state) async {
        switch (state) {
          case AuthenticateUserError error:
            if (error.nonFieldError != null) {
              showLocalizedError(context, error.nonFieldError!);
              break;
            }
            showGenericError(context, error.genericError);
            break;
          case AuthenticateUserSuccess(
            :final serverUrl,
            :final clientCertificate,
            :final token,
            :final additionalHeaders,
          ):
            final wasHandled = await guardUnsupportedApiVersion(
              context,
              state.apiVersion,
            );
            if (!wasHandled && context.mounted) {
              AddUserRoute(
                serverUrl: serverUrl,
                $extra: AddUserRouteExtra(
                  token: token,
                  additionalHeaders: additionalHeaders,
                  clientCertificate: clientCertificate,
                ),
              ).replace(context);
            }
            break;
          case AuthenticateUserOtpRequired(
            :final serverUrl,
            :final credentials,
            :final clientCertificate,
          ):
            OtpRoute(
              serverUrl: serverUrl,
              $extra: OtpRouteExtra(
                credentials: credentials,
                clientCertificate: clientCertificate,
              ),
            ).push(context);
            break;
          default:
            break;
        }
      },
      child: Scaffold(
        persistentFooterButtons: [AppLogsFooterWidget().padded()],
        persistentFooterAlignment: AlignmentDirectional.center,
        persistentFooterDecoration: BoxDecoration(),
        resizeToAvoidBottomInset: false,
        appBar: AppBar(title: Text(S.of(context)!.connectToPaperless)),
        body: FormBuilder(
          key: _formKey,
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Assets.logos.paperlessLogoGreenPng.image(
                  width: 150,
                  height: 150,
                ),
                Text(
                  'Paperless Mobile',
                  style: Theme.of(context).textTheme.displaySmall,
                ).padded(),
                SizedBox(height: 24),
                AuthenticationCredentialsFormField(
                  formKey: _formKey,
                  onSubmitted: _onSubmit,
                  initialUsername: widget.initialCredentials?.mapOrNull(
                    password: (value) => value.username,
                  ),
                ),
                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  spacing: 8,
                  children: [
                    TextButton.icon(
                      onPressed: () {
                        context.pop();
                      },
                      icon: Icon(Icons.arrow_back),
                      label: Text(S.of(context)!.edit),
                    ),
                    _buildSubmitButton(),
                  ],
                ).padded(),
                if (_ssoProviders != null)
                  BlocBuilder<AuthenticateUserCubit, AuthenticateUserState>(
                    builder: (context, state) =>
                        FutureBuilder<List<SsoProvider>>(
                          future: _ssoProviders,
                          builder: (context, snapshot) {
                            final providers =
                                snapshot.connectionState == ConnectionState.done
                                ? snapshot.data ?? const <SsoProvider>[]
                                : const <SsoProvider>[];
                            final strings = S.of(context)!;
                            final enabled =
                                !_webLoginPending &&
                                state is! AuthenticateUserChecking;
                            return Column(
                              children: [
                                for (final provider in providers)
                                  OutlinedButton.icon(
                                    onPressed: enabled
                                        ? () => _loginInBrowser(provider.path)
                                        : null,
                                    icon: const Icon(Icons.login),
                                    label: Text(
                                      strings.webLoginSignInWith(provider.name),
                                    ),
                                  ),
                                if (providers.isEmpty)
                                  OutlinedButton.icon(
                                    onPressed: enabled ? _loginInBrowser : null,
                                    icon: const Icon(Icons.language),
                                    label: Text(
                                      strings.signInOnPaperlessWebsite,
                                    ),
                                  ),
                              ],
                            );
                          },
                        ),
                  ).padded(),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildSubmitButton() {
    return BlocBuilder<AuthenticateUserCubit, AuthenticateUserState>(
      builder: (context, state) {
        return switch (state) {
          AuthenticateUserChecking() => FilledButton.icon(
            onPressed: null,
            label: Text(S.of(context)!.signIn),
            icon: SizedBox(
              width: 20,
              height: 20,
              child: CircularProgressIndicator(),
            ),
          ),
          _ => FilledButton(
            onPressed: _onSubmit,
            child: Text(S.of(context)!.signIn),
          ),
        };
      },
    );
  }

  Future<void> _onSubmit() async {
    if (_webLoginPending) return;
    FocusScope.of(context).unfocus();
    if (_formKey.currentState?.saveAndValidate() ?? false) {
      final form = _formKey.currentState!.value;
      final credentials =
          form[AuthenticationCredentialsFormField.fkCredentials]
              as AuthenticationCredentials;

      context.read<AuthenticateUserCubit>().login(
        serverUrl: widget.serverUrl,
        // We can safely enforce non-null here since the validation already took care of it
        credentials: credentials,
        clientCertificate: widget.clientCertificate,
        additionalHeaders: widget.additionalHeaders,
      );
    }
  }

  Future<void> _loginInBrowser([String? providerPath]) async {
    final strings = S.of(context)!;
    final origin = httpsOrigin(widget.serverUrl)!;
    setState(() => _webLoginPending = true);
    try {
      final certificate = widget.clientCertificate;
      final token = await androidAuthentication
          .invokeMethod<String>('webLogin', {
            'server': widget.serverUrl,
            'providerPath': providerPath,
            'alias': certificate?.keyChainAlias,
            'keyChainOrigin': certificate?.trustedOrigin,
            'pkcs12': certificate?.bytes,
            'passphrase': certificate?.passphrase,
          });
      if (mounted && token != null) {
        final verifiedConnection =
            certificate?.copyWith(trustedOrigin: origin) ??
            ClientCertificate(trustedOrigin: origin);
        await context.read<AuthenticateUserCubit>().login(
          serverUrl: widget.serverUrl,
          credentials: AuthenticationCredentials.apiKey(apiKey: token),
          clientCertificate: verifiedConnection,
          additionalHeaders: widget.additionalHeaders,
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
      if (mounted) setState(() => _webLoginPending = false);
    }
  }
}
