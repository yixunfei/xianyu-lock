import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';

/// Implements the explicit user-triggered security lock boundary.
mixin VeraCryptPageQuickLock<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  Future<void> veraCryptQuickLockAndUnload() async {
    if (veraCryptQuickLockBusy || !veraCryptHasUnlockedContainer) {
      return;
    }
    veraCryptQuickLockBusy = true;
    if (mounted) {
      setState(() {
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.quick_lock.checking',
        );
      });
    }

    final manifest = veraCryptWorkspaceManifest;
    var discardConfirmationRequired = false;
    if (manifest != null) {
      try {
        final changes = await veraCryptWorkspaceManager.detectChanges(
          manifest.workspaceId,
        );
        if (mounted && identical(veraCryptWorkspaceManifest, manifest)) {
          setState(() {
            veraCryptWorkspaceManifest = changes.manifest;
            veraCryptWorkspaceChangeStatus = changes.status;
          });
        }
        discardConfirmationRequired =
            changes.status != ToolboxVeraCryptWorkspaceChangeStatus.unchanged;
      } on Object {
        // If the change check is indeterminate, require an explicit discard
        // acknowledgement instead of risking silent data loss.
        discardConfirmationRequired = true;
      }
    }

    if (discardConfirmationRequired) {
      final confirmed = await _confirmDiscardWorkspace();
      if (confirmed != true) {
        _finishQuickLockWithoutClearing();
        return;
      }
    }

    veraCryptBeginSensitiveOperation();
    Object? cleanupError;
    try {
      try {
        await _closeUnlockedSessions();
      } on Object catch (error) {
        cleanupError = error;
      }
      final workspaceId = veraCryptWorkspaceManifest?.workspaceId;
      if (workspaceId != null) {
        try {
          await veraCryptWorkspaceManager.discardForSecurityLock(workspaceId);
        } on Object catch (error) {
          cleanupError ??= error;
        }
      }
    } finally {
      if (!mounted) {
        veraCryptInvalidateSensitiveState(
          clearCredentials: true,
          clearKeyFile: true,
        );
      } else {
        setState(() {
          veraCryptInvalidateSensitiveState(
            clearCredentials: true,
            clearKeyFile: true,
          );
          veraCryptQuickLockBusy = false;
          veraCryptError = cryptoToolText(
            context,
            cleanupError == null
                ? 'toolbox.crypto.veracrypt.quick_lock.completed'
                : 'toolbox.crypto.veracrypt.quick_lock.cleanup_failed',
          );
        });
      }
    }
  }

  Future<void> _closeUnlockedSessions() async {
    veraCryptPreparedSessionTimer?.cancel();
    veraCryptPreparedSessionTimer = null;
    final filesystemSession = veraCryptFsSession;
    final preparedSession = veraCryptPreparedSession;
    Object? closeError;
    StackTrace? closeStack;
    if (filesystemSession != null && !filesystemSession.isClosed) {
      try {
        await filesystemSession.close();
      } on Object catch (error, stack) {
        closeError = error;
        closeStack = stack;
      }
    }
    if (preparedSession != null &&
        !identical(preparedSession, filesystemSession) &&
        !preparedSession.isClosed) {
      try {
        await preparedSession.close();
      } on Object catch (error, stack) {
        closeError ??= error;
        closeStack ??= stack;
      }
    }
    if (closeError != null) {
      Error.throwWithStackTrace(closeError, closeStack!);
    }
  }

  Future<bool?> _confirmDiscardWorkspace() {
    return showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.quick_lock.unsaved_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.quick_lock.unsaved_message',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.common.cancel'),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.quick_lock.discard_and_lock',
              ),
            ),
          ),
        ],
      ),
    );
  }

  void _finishQuickLockWithoutClearing() {
    if (!mounted) {
      veraCryptQuickLockBusy = false;
      return;
    }
    setState(() {
      veraCryptQuickLockBusy = false;
      veraCryptWorkspaceStatus = null;
    });
  }
}
