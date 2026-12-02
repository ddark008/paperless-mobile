import 'dart:async';

import 'package:dio/dio.dart';
import 'package:flutter/services.dart';

const androidAuthentication = MethodChannel('paperless_mobile/android_auth');

Future<String?> chooseKeyChain(String origin, {String? previousAlias}) =>
    androidAuthentication.invokeMethod<String>('chooseKeyChain', {
      'origin': origin,
      'alias': previousAlias,
    });

String? httpsOrigin(String? address) {
  final uri = address == null ? null : Uri.tryParse(address.trim());
  if (uri == null ||
      uri.scheme != 'https' ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      uri.port < 1 ||
      uri.port > 65535) {
    return null;
  }
  return uri.origin;
}

class AndroidKeyChainAdapter implements HttpClientAdapter {
  static const _transport = MethodChannel('paperless_mobile/keychain_http');
  static final _uploads = <int, StreamIterator<Uint8List>>{};
  static Future<Uint8List?> _uploadChunk(MethodCall call) async {
    if (call.method != 'upload') {
      throw MissingPluginException();
    }
    final upload = _uploads[call.arguments as int];
    if (upload != null && await upload.moveNext()) {
      return upload.current;
    }
    return null;
  }

  static int _nextId = 0;
  final String? alias;
  final String? origin;
  final Uint8List? pkcs12;
  final String? passphrase;
  final _activeRequests = <int>{};
  bool _closed = false;

  AndroidKeyChainAdapter({
    this.alias,
    required this.origin,
    this.pkcs12,
    this.passphrase,
  }) {
    _transport.setMethodCallHandler(_uploadChunk);
  }

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    if (_closed) {
      throw StateError('HTTP adapter closed');
    }
    if (origin == null || httpsOrigin(options.uri.toString()) != origin) {
      throw PlatformException(code: 'keychain_origin');
    }

    final id = _nextId++;
    _activeRequests.add(id);
    unawaited(cancelFuture?.then((_) => _release(id)));
    try {
      if (requestStream != null) {
        _uploads[id] = StreamIterator(requestStream);
      }
      final response = (await _transport.invokeMapMethod<String, dynamic>(
        'start',
        {
          'id': id,
          'url': options.uri.toString(),
          'origin': origin,
          'alias': alias,
          'pkcs12': pkcs12,
          'passphrase': passphrase,
          'method': options.method,
          'headers': {
            for (final entry in options.headers.entries)
              if (entry.value != null)
                entry.key: switch (entry.value) {
                  Iterable values =>
                    values.map((value) => value.toString()).toList(),
                  final value => [value.toString()],
                },
          },
          'upload': requestStream != null,
          'connectTimeout': options.connectTimeout?.inMilliseconds,
          'sendTimeout': options.sendTimeout?.inMilliseconds,
          'receiveTimeout': options.receiveTimeout?.inMilliseconds,
          'maxRedirects': options.followRedirects ? options.maxRedirects : 0,
        },
      ))!;
      final headers = (response['headers'] as Map).map(
        (key, values) =>
            MapEntry(key as String, (values as List).cast<String>()),
      );
      return ResponseBody(
        _read(id, options),
        response['status'] as int,
        headers: headers,
        statusMessage: response['message'] as String,
        isRedirect: response['redirect'] as bool,
        redirects: (response['redirects'] as List).map((entry) {
          final redirect = entry as List;
          return RedirectRecord(
            redirect[0] as int,
            redirect[1] as String,
            Uri.parse(redirect[2] as String),
          );
        }).toList(),
        onClose: () => unawaited(_release(id)),
      );
    } on PlatformException catch (error) {
      await _release(id);
      if (error.code == 'timeout') {
        throw DioException.receiveTimeout(
          timeout: options.receiveTimeout ?? Duration.zero,
          requestOptions: options,
          error: error,
        );
      }
      rethrow;
    } catch (_) {
      await _release(id);
      rethrow;
    } finally {
      await _uploads.remove(id)?.cancel();
    }
  }

  Stream<Uint8List> _read(int id, RequestOptions options) async* {
    try {
      while (_activeRequests.contains(id)) {
        final bytes = await _transport.invokeMethod<Uint8List>('read', id);
        if (!_activeRequests.contains(id)) break;
        if (bytes == null) return;
        yield bytes;
      }
      throw DioException.requestCancelled(
        requestOptions: options,
        reason: null,
      );
    } finally {
      await _release(id);
    }
  }

  Future<void> _release(int id) async {
    if (_activeRequests.remove(id)) {
      try {
        await _transport.invokeMethod<void>('close', id);
      } finally {
        await _uploads.remove(id)?.cancel();
      }
    }
  }

  @override
  void close({bool force = false}) {
    _closed = true;
    if (force) {
      for (final id in _activeRequests.toList()) {
        unawaited(_release(id));
      }
    }
  }
}
