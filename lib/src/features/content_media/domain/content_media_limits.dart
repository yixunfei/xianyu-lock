const int contentMediaMaxTextUtf8Bytes = 4 * 1024 * 1024;
const int contentMediaMaxNetworkUrlCharacters = 4096;
const int contentMediaMaxSynchronousSizeDisplayCodeUnits = 64 * 1024;

const Duration contentMediaNetworkImageTotalTimeout = Duration(seconds: 35);
const Duration contentMediaNetworkImageIdleTimeout = Duration(seconds: 6);
const Duration contentMediaProviderCleanupTimeout = Duration(seconds: 2);
const Duration contentMediaPickerInteractionTimeout = Duration(seconds: 60);
const Duration contentMediaPickerAdoptionTimeout = Duration(seconds: 10);
const Duration contentMediaAudioStartTimeout = Duration(seconds: 20);
