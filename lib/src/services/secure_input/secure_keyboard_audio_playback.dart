import 'package:audioplayers/audioplayers.dart';

abstract interface class SecureKeyboardAudioPlayback {
  Stream<void> get onPlayerComplete;

  Future<void> play(Source source, {required double volume});

  Future<void> stop();

  Future<void> seek(Duration position);

  Future<void> setVolume(double volume);

  Future<void> setReleaseMode(ReleaseMode releaseMode);

  Future<void> dispose();
}

typedef SecureKeyboardAudioPlaybackFactory =
    SecureKeyboardAudioPlayback Function();

SecureKeyboardAudioPlayback createSecureKeyboardAudioPlayback() =>
    _AudioplayersSecureKeyboardAudioPlayback(AudioPlayer());

final class _AudioplayersSecureKeyboardAudioPlayback
    implements SecureKeyboardAudioPlayback {
  _AudioplayersSecureKeyboardAudioPlayback(this._player);

  final AudioPlayer _player;

  @override
  Stream<void> get onPlayerComplete => _player.onPlayerComplete;

  @override
  Future<void> play(Source source, {required double volume}) =>
      _player.play(source, volume: volume);

  @override
  Future<void> stop() => _player.stop();

  @override
  Future<void> seek(Duration position) => _player.seek(position);

  @override
  Future<void> setVolume(double volume) => _player.setVolume(volume);

  @override
  Future<void> setReleaseMode(ReleaseMode releaseMode) =>
      _player.setReleaseMode(releaseMode);

  @override
  Future<void> dispose() => _player.dispose();
}
