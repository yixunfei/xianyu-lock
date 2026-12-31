import 'dart:async';

import 'package:flutter/material.dart';

import '../../services/toolbox_crypto_service.dart';
import 'crypto_tool_widgets.dart';

enum ToolboxManagedKeyPurpose {
  recipientPublic,
  recipientPrivate,
  signingPrivate,
  verificationPublic,
}

enum ToolboxManagedKeyAlgorithmFilter { all, mlDsa65, ec, sm2 }

final class ToolboxManagedAsymmetricKeySelection {
  const ToolboxManagedAsymmetricKeySelection({
    required this.record,
    this.publicKeyPem,
  });

  final ToolboxAsymmetricKeyRecord record;
  final String? publicKeyPem;

  ToolboxCryptoSignatureMode get signatureMode => switch (record.algorithm) {
    ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
      ToolboxCryptoSignatureMode.mlDsa65,
    ToolboxCryptoAsymmetricAlgorithm.ec =>
      ToolboxCryptoSignatureMode.ecdsaSha256,
    ToolboxCryptoAsymmetricAlgorithm.sm2 => ToolboxCryptoSignatureMode.sm2Sm3,
  };
}

class ToolboxManagedAsymmetricKeySelector extends StatefulWidget {
  const ToolboxManagedAsymmetricKeySelector({
    required this.purpose,
    required this.onChanged,
    this.enabled = true,
    this.repository,
    this.showAlgorithmFilter = false,
    this.compactAlgorithmFilter = false,
    this.onManageKeys,
    super.key,
  });

  final ToolboxManagedKeyPurpose purpose;
  final ValueChanged<ToolboxManagedAsymmetricKeySelection?> onChanged;
  final bool enabled;
  final ToolboxAsymmetricKeyRepository? repository;
  final bool showAlgorithmFilter;
  final bool compactAlgorithmFilter;
  final VoidCallback? onManageKeys;

  @override
  State<ToolboxManagedAsymmetricKeySelector> createState() =>
      _ToolboxManagedAsymmetricKeySelectorState();
}

class _ToolboxManagedAsymmetricKeySelectorState
    extends State<ToolboxManagedAsymmetricKeySelector> {
  late final ToolboxAsymmetricKeyRepository _repository =
      widget.repository ?? ToolboxAsymmetricKeyRepository();
  List<ToolboxAsymmetricKeyRecord> _records =
      const <ToolboxAsymmetricKeyRecord>[];
  String? _selectedFingerprint;
  String? _error;
  bool _loading = true;
  int _loadEpoch = 0;
  ToolboxManagedKeyAlgorithmFilter _algorithmFilter =
      ToolboxManagedKeyAlgorithmFilter.all;
  StreamSubscription<int>? _changeSubscription;

  bool get _requiresPrivateKey => switch (widget.purpose) {
    ToolboxManagedKeyPurpose.recipientPrivate ||
    ToolboxManagedKeyPurpose.signingPrivate => true,
    ToolboxManagedKeyPurpose.recipientPublic ||
    ToolboxManagedKeyPurpose.verificationPublic => false,
  };

  bool get _recipientPurpose =>
      widget.purpose == ToolboxManagedKeyPurpose.recipientPublic ||
      widget.purpose == ToolboxManagedKeyPurpose.recipientPrivate;

  @override
  void didUpdateWidget(
    covariant ToolboxManagedAsymmetricKeySelector oldWidget,
  ) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.purpose != widget.purpose) {
      _algorithmFilter = ToolboxManagedKeyAlgorithmFilter.all;
      unawaited(_reload());
    }
  }

  @override
  void initState() {
    super.initState();
    _changeSubscription = _repository.changes.listen((_) {
      if (mounted) {
        unawaited(_reload());
      }
    });
    unawaited(_reload());
  }

  @override
  void dispose() {
    _loadEpoch += 1;
    unawaited(_changeSubscription?.cancel());
    super.dispose();
  }

  List<ToolboxAsymmetricKeyRecord> get _visibleRecords {
    final algorithm = switch (_algorithmFilter) {
      ToolboxManagedKeyAlgorithmFilter.all => null,
      ToolboxManagedKeyAlgorithmFilter.mlDsa65 =>
        ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      ToolboxManagedKeyAlgorithmFilter.ec =>
        ToolboxCryptoAsymmetricAlgorithm.ec,
      ToolboxManagedKeyAlgorithmFilter.sm2 =>
        ToolboxCryptoAsymmetricAlgorithm.sm2,
    };
    if (algorithm == null) {
      return _records;
    }
    return _records
        .where((record) => record.algorithm == algorithm)
        .toList(growable: false);
  }

  Future<void> _reload() async {
    final epoch = ++_loadEpoch;
    if (mounted) {
      setState(() {
        _loading = true;
        _error = null;
      });
    }
    try {
      final allRecords = await _repository.list();
      if (!mounted || epoch != _loadEpoch) {
        return;
      }
      final previousFingerprint = _selectedFingerprint;
      final records = allRecords
          .where(
            (record) =>
                (!_recipientPurpose || record.algorithm.supportsRecipient) &&
                (!_requiresPrivateKey || record.hasPrivateKey),
          )
          .toList();
      final selectedStillExists =
          previousFingerprint != null &&
          records.any(
            (record) =>
                record.fingerprint == previousFingerprint &&
                _matchesAlgorithmFilter(record),
          );
      setState(() {
        _records = List<ToolboxAsymmetricKeyRecord>.unmodifiable(records);
        _selectedFingerprint = selectedStillExists ? previousFingerprint : null;
        _loading = false;
      });
      if (previousFingerprint != null && !selectedStillExists) {
        widget.onChanged(null);
      }
    } catch (error) {
      if (!mounted || epoch != _loadEpoch) {
        return;
      }
      final hadSelection = _selectedFingerprint != null;
      setState(() {
        _selectedFingerprint = null;
        _loading = false;
        _error = _friendlyError(error);
      });
      if (hadSelection) {
        widget.onChanged(null);
      }
    }
  }

  Future<void> _select(String? fingerprint) async {
    final epoch = ++_loadEpoch;
    final hadSelection = _selectedFingerprint != null;
    setState(() {
      _selectedFingerprint = null;
      _loading = fingerprint != null;
      _error = null;
    });
    if (hadSelection || fingerprint == null) {
      widget.onChanged(null);
    }
    if (fingerprint == null) {
      return;
    }
    try {
      final record = _records.singleWhere(
        (item) => item.fingerprint == fingerprint,
      );
      final publicKeyPem = _requiresPrivateKey
          ? null
          : await _repository.loadPublicKey(fingerprint);
      if (!mounted || epoch != _loadEpoch) {
        return;
      }
      setState(() {
        _selectedFingerprint = fingerprint;
        _loading = false;
      });
      widget.onChanged(
        ToolboxManagedAsymmetricKeySelection(
          record: record,
          publicKeyPem: publicKeyPem,
        ),
      );
    } catch (error) {
      if (!mounted || epoch != _loadEpoch) {
        return;
      }
      setState(() {
        _selectedFingerprint = null;
        _loading = false;
        _error = _friendlyError(error);
      });
      widget.onChanged(null);
    }
  }

  void _selectAlgorithmFilter(ToolboxManagedKeyAlgorithmFilter filter) {
    if (_algorithmFilter == filter) {
      return;
    }
    final selected = _records
        .where((record) => record.fingerprint == _selectedFingerprint)
        .firstOrNull;
    final selectionRemainsVisible =
        selected != null && _matchesAlgorithmFilter(selected, filter: filter);
    setState(() {
      _algorithmFilter = filter;
      if (!selectionRemainsVisible) {
        _selectedFingerprint = null;
      }
      _error = null;
    });
    if (!selectionRemainsVisible && selected != null) {
      widget.onChanged(null);
    }
  }

  bool _matchesAlgorithmFilter(
    ToolboxAsymmetricKeyRecord record, {
    ToolboxManagedKeyAlgorithmFilter? filter,
  }) {
    return switch (filter ?? _algorithmFilter) {
      ToolboxManagedKeyAlgorithmFilter.all => true,
      ToolboxManagedKeyAlgorithmFilter.mlDsa65 =>
        record.algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      ToolboxManagedKeyAlgorithmFilter.ec =>
        record.algorithm == ToolboxCryptoAsymmetricAlgorithm.ec,
      ToolboxManagedKeyAlgorithmFilter.sm2 =>
        record.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2,
    };
  }

  String _friendlyError(Object error) {
    if (error is ToolboxAsymmetricKeyRepositoryException) {
      return error.message;
    }
    if (error is ToolboxCryptoException) {
      return error.message;
    }
    return 'Managed key could not be loaded.';
  }

  Widget _buildAlgorithmFilter(BuildContext context, bool canInteract) {
    if (!widget.compactAlgorithmFilter) {
      return CryptoToolSegmentedField<ToolboxManagedKeyAlgorithmFilter>(
        label: cryptoToolText(
          context,
          'toolbox.crypto.managed_key.algorithm_filter',
        ),
        value: _algorithmFilter,
        options: <CryptoToolOption<ToolboxManagedKeyAlgorithmFilter>>[
          const CryptoToolOption<ToolboxManagedKeyAlgorithmFilter>(
            value: ToolboxManagedKeyAlgorithmFilter.all,
            labelKey: 'toolbox.crypto.managed_key.algorithm_all',
          ),
          if (!_recipientPurpose)
            const CryptoToolOption<ToolboxManagedKeyAlgorithmFilter>(
              value: ToolboxManagedKeyAlgorithmFilter.mlDsa65,
              labelKey: 'toolbox.crypto.asymmetric.algorithm.ml_dsa_65',
            ),
          const CryptoToolOption<ToolboxManagedKeyAlgorithmFilter>(
            value: ToolboxManagedKeyAlgorithmFilter.ec,
            labelKey: 'toolbox.crypto.managed_key.algorithm_ec',
          ),
          const CryptoToolOption<ToolboxManagedKeyAlgorithmFilter>(
            value: ToolboxManagedKeyAlgorithmFilter.sm2,
            labelKey: 'toolbox.crypto.managed_key.algorithm_sm2',
          ),
        ],
        onChanged: canInteract ? _selectAlgorithmFilter : (_) {},
      );
    }
    return DropdownButtonFormField<ToolboxManagedKeyAlgorithmFilter>(
      key: const ValueKey<String>('managed_key_compact_algorithm_filter'),
      initialValue: _algorithmFilter,
      isExpanded: true,
      decoration: InputDecoration(
        labelText: cryptoToolText(
          context,
          'toolbox.crypto.managed_key.algorithm_filter',
        ),
      ),
      items: ToolboxManagedKeyAlgorithmFilter.values
          .where(
            (filter) =>
                !_recipientPurpose ||
                filter != ToolboxManagedKeyAlgorithmFilter.mlDsa65,
          )
          .map(
            (filter) => DropdownMenuItem<ToolboxManagedKeyAlgorithmFilter>(
              value: filter,
              child: Text(cryptoToolText(context, _algorithmFilterKey(filter))),
            ),
          )
          .toList(growable: false),
      onChanged: canInteract
          ? (filter) {
              if (filter != null) {
                _selectAlgorithmFilter(filter);
              }
            }
          : null,
    );
  }

  String _algorithmFilterKey(ToolboxManagedKeyAlgorithmFilter filter) =>
      switch (filter) {
        ToolboxManagedKeyAlgorithmFilter.all =>
          'toolbox.crypto.managed_key.algorithm_all',
        ToolboxManagedKeyAlgorithmFilter.mlDsa65 =>
          'toolbox.crypto.asymmetric.algorithm.ml_dsa_65',
        ToolboxManagedKeyAlgorithmFilter.ec =>
          'toolbox.crypto.managed_key.algorithm_ec',
        ToolboxManagedKeyAlgorithmFilter.sm2 =>
          'toolbox.crypto.managed_key.algorithm_sm2',
      };

  @override
  Widget build(BuildContext context) {
    final canInteract = widget.enabled && !_loading;
    final visibleRecords = _visibleRecords;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (widget.showAlgorithmFilter) ...<Widget>[
          _buildAlgorithmFilter(context, canInteract),
          const SizedBox(height: 10),
        ],
        Row(
          crossAxisAlignment: CrossAxisAlignment.end,
          children: <Widget>[
            Expanded(
              child: DropdownButtonFormField<String?>(
                key: ValueKey((_loadEpoch, _selectedFingerprint)),
                initialValue: _selectedFingerprint,
                isExpanded: true,
                decoration: InputDecoration(
                  labelText: cryptoToolText(context, _purposeLabelKey),
                ),
                items: <DropdownMenuItem<String?>>[
                  DropdownMenuItem<String?>(
                    value: null,
                    child: Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.managed_key.none',
                      ),
                    ),
                  ),
                  for (final record in visibleRecords)
                    DropdownMenuItem<String?>(
                      value: record.fingerprint,
                      child: Text(
                        _recordLabel(record),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                ],
                onChanged: canInteract
                    ? (fingerprint) => unawaited(_select(fingerprint))
                    : null,
              ),
            ),
            const SizedBox(width: 8),
            IconButton.filledTonal(
              tooltip: cryptoToolText(
                context,
                'toolbox.crypto.managed_key.reload',
              ),
              onPressed: canInteract ? _reload : null,
              icon: _loading
                  ? const Icon(Icons.hourglass_top_rounded)
                  : const Icon(Icons.refresh_rounded),
            ),
            if (widget.onManageKeys != null) ...<Widget>[
              const SizedBox(width: 8),
              IconButton.filledTonal(
                key: const ValueKey<String>('managed_key_open_manager_button'),
                tooltip: cryptoToolText(
                  context,
                  'toolbox.crypto.managed_key.open_manager',
                ),
                onPressed: widget.enabled ? widget.onManageKeys : null,
                icon: const Icon(Icons.key_rounded),
              ),
            ],
          ],
        ),
        if (!_requiresPrivateKey && _selectedFingerprint != null) ...<Widget>[
          const SizedBox(height: 8),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.asymmetric.stage_ready',
              params: <String, Object?>{'fingerprint': _selectedFingerprint!},
            ),
          ),
        ],
        if (visibleRecords.isEmpty && !_loading) ...<Widget>[
          const SizedBox(height: 8),
          Text(
            cryptoToolText(context, 'toolbox.crypto.managed_key.empty'),
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
        if (_error != null) ...<Widget>[
          const SizedBox(height: 8),
          Text(
            _error!,
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(color: Theme.of(context).colorScheme.error),
          ),
        ],
      ],
    );
  }

  String get _purposeLabelKey => switch (widget.purpose) {
    ToolboxManagedKeyPurpose.recipientPublic =>
      'toolbox.crypto.managed_key.recipient_public',
    ToolboxManagedKeyPurpose.recipientPrivate =>
      'toolbox.crypto.managed_key.recipient_private',
    ToolboxManagedKeyPurpose.signingPrivate =>
      'toolbox.crypto.managed_key.signing_private',
    ToolboxManagedKeyPurpose.verificationPublic =>
      'toolbox.crypto.managed_key.verification_public',
  };

  String _recordLabel(ToolboxAsymmetricKeyRecord record) {
    return '${record.displayName} · ${record.algorithmDescription} · '
        '${record.fingerprint.substring(0, 12)}';
  }
}
