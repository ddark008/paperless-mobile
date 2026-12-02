import 'dart:convert';
import 'dart:typed_data';

import 'package:freezed_annotation/freezed_annotation.dart';

part 'client_certificate.freezed.dart';
part 'client_certificate.g.dart';

@freezed
abstract class ClientCertificate with _$ClientCertificate {
  factory ClientCertificate({
    // ignore: invalid_annotation_target
    @JsonKey(fromJson: _decodeBytes, toJson: _encodeBytes) Uint8List? bytes,
    String? filename,
    String? passphrase,
    String? keyChainAlias,
    String? trustedOrigin,
  }) = _ClientCertificate;

  factory ClientCertificate.fromJson(Map<String, dynamic> json) =>
      _$ClientCertificateFromJson(json);
}

Uint8List? _decodeBytes(String? value) =>
    value == null ? null : base64Decode(value);

String? _encodeBytes(Uint8List? value) =>
    value == null ? null : base64Encode(value);
