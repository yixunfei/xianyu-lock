#include "secure_secret_channel.h"

#include <dlfcn.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace {

constexpr char kChannelName[] =
    "app.vocabulary.cipher_vault_toolbox/secure_secret";
constexpr int64_t kProtocolVersion = 1;
constexpr int64_t kMaximumUtf8Bytes = 64 * 1024;
constexpr size_t kMaximumLabelUnits = 512;
constexpr int64_t kMaximumTtlSeconds = 600;
constexpr int32_t kMemoryLockUnavailableCode = 11;

using CreateCredential = int32_t (*)(const uint16_t*, size_t, size_t,
                                     uint64_t*, uint8_t*);
using EditCredentialScalarRange = int32_t (*)(
    uint64_t, size_t, size_t, const uint16_t*, size_t, size_t*, size_t*,
    size_t*);
using DestroySecret = int32_t (*)(uint64_t);
using CredentialMetadata = int32_t (*)(uint64_t, uint8_t*, size_t*, size_t*,
                                       size_t*, uint8_t*);
using SecureZero = int32_t (*)(uint8_t*, size_t);
using CredentialUtf16Length = int32_t (*)(uint64_t, size_t*);
using CredentialWriteUtf16 = int32_t (*)(uint64_t, uint16_t*, size_t);

struct NativeCoreApi {
  void* module = nullptr;
  CreateCredential create_credential = nullptr;
  EditCredentialScalarRange edit_credential_scalar_range = nullptr;
  DestroySecret destroy_secret = nullptr;
  CredentialMetadata credential_metadata = nullptr;
  SecureZero secure_zero = nullptr;
  CredentialUtf16Length credential_utf16_length = nullptr;
  CredentialWriteUtf16 credential_write_utf16 = nullptr;

  bool Load() {
    if (IsComplete()) {
      return true;
    }
    ResolveFrom(RTLD_DEFAULT);
    if (IsComplete()) {
      return true;
    }
    module = dlopen("libcipher_vault_crypto_core.so", RTLD_NOW | RTLD_LOCAL);
    if (module == nullptr) {
      return false;
    }
    ResolveFrom(module);
    return IsComplete();
  }

 private:
  bool IsComplete() const {
    return create_credential != nullptr &&
           edit_credential_scalar_range != nullptr && destroy_secret != nullptr &&
           credential_metadata != nullptr &&
           secure_zero != nullptr && credential_utf16_length != nullptr &&
           credential_write_utf16 != nullptr;
  }

  void ResolveFrom(void* source) {
    create_credential = reinterpret_cast<CreateCredential>(
        dlsym(source, "cvt_crypto_protected_secret_create_utf16"));
    edit_credential_scalar_range =
        reinterpret_cast<EditCredentialScalarRange>(dlsym(
            source, "cvt_crypto_protected_credential_edit_scalar_range"));
    destroy_secret = reinterpret_cast<DestroySecret>(
        dlsym(source, "cvt_crypto_protected_secret_destroy"));
    credential_metadata = reinterpret_cast<CredentialMetadata>(
        dlsym(source, "cvt_crypto_protected_secret_metadata"));
    secure_zero = reinterpret_cast<SecureZero>(
        dlsym(source, "cvt_crypto_secure_zero"));
    credential_utf16_length = reinterpret_cast<CredentialUtf16Length>(dlsym(
        source, "cvt_crypto_protected_credential_utf16_length"));
    credential_write_utf16 = reinterpret_cast<CredentialWriteUtf16>(dlsym(
        source, "cvt_crypto_protected_credential_write_utf16"));
  }
};

NativeCoreApi& CoreApi() {
  static NativeCoreApi api;
  return api;
}

struct PromptConfiguration {
  std::string title;
  std::string message;
  std::string confirm_label;
  std::string cancel_label;
  std::string invalid_label;
  size_t maximum_utf8_bytes = 0;
  bool allow_empty = false;
  bool payload = false;
  std::string paste_label;
};

struct PromptOutcome {
  std::string status = "cancelled";
  uint64_t handle = 0;
  int64_t utf16_length = 0;
  int64_t protection = 0;
  int64_t native_code = 0;
  bool has_handle = false;
  bool has_metadata = false;
  bool has_native_code = false;
};

struct RevealConfiguration {
  uint64_t handle = 0;
  std::string title;
  std::string dismiss_label;
  int64_t ttl_seconds = 0;
};

struct ClipboardConfiguration {
  uint64_t handle = 0;
  int64_t ttl_seconds = 0;
};

struct PasteConfiguration {
  uint64_t handle = 0;
  int64_t start_scalar_offset = 0;
  int64_t end_scalar_offset = 0;
  int64_t maximum_utf8_bytes = 0;
};

struct ActionOutcome {
  std::string status = "invalid";
  int64_t native_code = 0;
  bool has_native_code = false;
};

struct PasteOutcome {
  std::string status = "invalid";
  int64_t utf8_length = 0;
  int64_t utf16_length = 0;
  int64_t scalar_length = 0;
  int64_t cursor_scalar_offset = 0;
  int64_t native_code = 0;
  bool has_metadata = false;
  bool has_native_code = false;
};

struct ChannelState {
  explicit ChannelState(GtkWindow* prompt_owner)
      : owner(GTK_WINDOW(g_object_ref(prompt_owner))) {}

  ~ChannelState() { g_object_unref(owner); }

  GtkWindow* owner;
  bool prompt_active = false;
};

bool IsExactInteger(FlValue* value, int64_t* output) {
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_INT) {
    return false;
  }
  *output = fl_value_get_int(value);
  return true;
}

bool IsExactMap(FlValue* value, const char* const* expected_keys,
                size_t expected_count) {
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_MAP ||
      fl_value_get_length(value) != expected_count) {
    return false;
  }
  for (size_t index = 0; index < expected_count; ++index) {
    if (fl_value_lookup_string(value, expected_keys[index]) == nullptr) {
      return false;
    }
  }
  return true;
}

bool ReadLabel(FlValue* map, const char* key, std::string* output) {
  FlValue* value = fl_value_lookup_string(map, key);
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_STRING) {
    return false;
  }
  const gchar* label = fl_value_get_string(value);
  if (!g_utf8_validate(label, -1, nullptr) ||
      g_utf8_strlen(label, -1) > static_cast<glong>(kMaximumLabelUnits)) {
    return false;
  }
  *output = label;
  return true;
}

bool DecodePrompt(FlValue* arguments, bool payload, PromptConfiguration* output) {
  static const char* const kPromptKeys[] = {
      "protocolVersion", "title",        "message",     "confirmLabel",
      "cancelLabel",     "invalidLabel", "maxUtf8Bytes", "allowEmpty",
      "pasteLabel",
  };
  if (!IsExactMap(arguments, kPromptKeys,
                  sizeof(kPromptKeys) / sizeof(kPromptKeys[0]) -
                      (payload ? 0 : 1))) {
    return false;
  }
  int64_t version = 0;
  int64_t maximum = 0;
  FlValue* allow_empty = fl_value_lookup_string(arguments, "allowEmpty");
  if (!IsExactInteger(fl_value_lookup_string(arguments, "protocolVersion"),
                      &version) ||
      version != kProtocolVersion ||
      !IsExactInteger(fl_value_lookup_string(arguments, "maxUtf8Bytes"),
                      &maximum) ||
      maximum <= 0 || maximum > kMaximumUtf8Bytes || allow_empty == nullptr ||
      fl_value_get_type(allow_empty) != FL_VALUE_TYPE_BOOL ||
      !ReadLabel(arguments, "title", &output->title) ||
      !ReadLabel(arguments, "message", &output->message) ||
      !ReadLabel(arguments, "confirmLabel", &output->confirm_label) ||
      !ReadLabel(arguments, "cancelLabel", &output->cancel_label) ||
      !ReadLabel(arguments, "invalidLabel", &output->invalid_label) ||
      (payload && !ReadLabel(arguments, "pasteLabel", &output->paste_label))) {
    return false;
  }
  output->maximum_utf8_bytes = static_cast<size_t>(maximum);
  output->allow_empty = fl_value_get_bool(allow_empty);
  output->payload = payload;
  return true;
}

bool DecodeReveal(FlValue* arguments, RevealConfiguration* output) {
  static const char* const kKeys[] = {
      "protocolVersion", "handle", "title", "dismissLabel", "ttlSeconds"};
  if (!IsExactMap(arguments, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    return false;
  }
  int64_t version = 0;
  int64_t handle = 0;
  int64_t ttl = 0;
  if (!IsExactInteger(fl_value_lookup_string(arguments, "protocolVersion"),
                      &version) ||
      version != kProtocolVersion ||
      !IsExactInteger(fl_value_lookup_string(arguments, "handle"), &handle) ||
      handle <= 0 ||
      !IsExactInteger(fl_value_lookup_string(arguments, "ttlSeconds"), &ttl) ||
      ttl <= 0 || ttl > kMaximumTtlSeconds ||
      !ReadLabel(arguments, "title", &output->title) ||
      !ReadLabel(arguments, "dismissLabel", &output->dismiss_label)) {
    return false;
  }
  output->handle = static_cast<uint64_t>(handle);
  output->ttl_seconds = ttl;
  return true;
}

bool DecodeClipboard(FlValue* arguments, ClipboardConfiguration* output) {
  static const char* const kKeys[] = {"protocolVersion", "handle",
                                      "ttlSeconds"};
  if (!IsExactMap(arguments, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    return false;
  }
  int64_t version = 0;
  int64_t handle = 0;
  int64_t ttl = 0;
  if (!IsExactInteger(fl_value_lookup_string(arguments, "protocolVersion"),
                      &version) ||
      version != kProtocolVersion ||
      !IsExactInteger(fl_value_lookup_string(arguments, "handle"), &handle) ||
      handle <= 0 ||
      !IsExactInteger(fl_value_lookup_string(arguments, "ttlSeconds"), &ttl) ||
      ttl <= 0 || ttl > kMaximumTtlSeconds) {
    return false;
  }
  output->handle = static_cast<uint64_t>(handle);
  output->ttl_seconds = ttl;
  return true;
}

bool DecodePaste(FlValue* arguments, PasteConfiguration* output) {
  static const char* const kKeys[] = {
      "protocolVersion", "handle", "startScalarOffset", "endScalarOffset",
      "maxUtf8Bytes"};
  if (!IsExactMap(arguments, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    return false;
  }
  int64_t version = 0;
  int64_t handle = 0;
  int64_t start = 0;
  int64_t end = 0;
  int64_t maximum = 0;
  if (!IsExactInteger(fl_value_lookup_string(arguments, "protocolVersion"),
                      &version) ||
      version != kProtocolVersion ||
      !IsExactInteger(fl_value_lookup_string(arguments, "handle"), &handle) ||
      handle <= 0 ||
      !IsExactInteger(fl_value_lookup_string(arguments, "startScalarOffset"),
                      &start) ||
      !IsExactInteger(fl_value_lookup_string(arguments, "endScalarOffset"),
                      &end) ||
      start < 0 || end < start ||
      !IsExactInteger(fl_value_lookup_string(arguments, "maxUtf8Bytes"),
                      &maximum) ||
      maximum <= 0 || maximum > kMaximumUtf8Bytes) {
    return false;
  }
  *output = PasteConfiguration{static_cast<uint64_t>(handle), start, end,
                               maximum};
  return true;
}

enum class ClipboardReadStatus {
  kCompleted,
  kEmpty,
  kNonText,
  kTooLarge,
  kMalformed,
  kUnavailable,
};

ClipboardReadStatus ReadClipboardUtf16(int64_t maximum_utf8_bytes,
                                       std::vector<gunichar2>* output) {
  if (output == nullptr || maximum_utf8_bytes <= 0 || !CoreApi().Load()) {
    return ClipboardReadStatus::kUnavailable;
  }
  GtkClipboard* clipboard = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
  GdkAtom* targets = nullptr;
  gint target_count = 0;
  if (clipboard == nullptr ||
      !gtk_clipboard_wait_for_targets(clipboard, &targets, &target_count)) {
    return ClipboardReadStatus::kUnavailable;
  }
  if (target_count == 0) {
    g_free(targets);
    return ClipboardReadStatus::kEmpty;
  }
  GdkAtom text_target = GDK_NONE;
  GtkTargetList* text_targets = gtk_target_list_new(nullptr, 0);
  gtk_target_list_add_text_targets(text_targets, 0);
  for (gint index = 0; index < target_count; ++index) {
    guint info = 0;
    if (gtk_target_list_find(text_targets, targets[index], &info)) {
      text_target = targets[index];
      break;
    }
  }
  gtk_target_list_unref(text_targets);
  g_free(targets);
  if (text_target == GDK_NONE) {
    return ClipboardReadStatus::kNonText;
  }
  GtkSelectionData* selection =
      gtk_clipboard_wait_for_contents(clipboard, text_target);
  if (selection == nullptr) {
    return ClipboardReadStatus::kUnavailable;
  }
  const gint raw_length = gtk_selection_data_get_length(selection);
  const int64_t raw_limit = maximum_utf8_bytes * 4 + 4;
  if (raw_length < 0 || raw_length > raw_limit) {
    gtk_selection_data_free(selection);
    return raw_length > raw_limit ? ClipboardReadStatus::kTooLarge
                                  : ClipboardReadStatus::kUnavailable;
  }
  gchar* text = reinterpret_cast<gchar*>(gtk_selection_data_get_text(selection));
  gtk_selection_data_free(selection);
  if (text == nullptr) {
    return ClipboardReadStatus::kUnavailable;
  }
  const size_t text_length = std::strlen(text);
  ClipboardReadStatus status = ClipboardReadStatus::kCompleted;
  if (text_length == 0) {
    status = ClipboardReadStatus::kEmpty;
  } else if (text_length > static_cast<size_t>(maximum_utf8_bytes)) {
    status = ClipboardReadStatus::kTooLarge;
  } else if (!g_utf8_validate(text, static_cast<gssize>(text_length), nullptr)) {
    status = ClipboardReadStatus::kMalformed;
  } else {
    glong units_written = 0;
    GError* error = nullptr;
    gunichar2* units = g_utf8_to_utf16(
        text, static_cast<glong>(text_length), nullptr, &units_written, &error);
    if (units == nullptr || error != nullptr || units_written <= 0) {
      status = ClipboardReadStatus::kMalformed;
    } else {
      output->assign(units, units + units_written);
    }
    if (units != nullptr) {
      CoreApi().secure_zero(reinterpret_cast<uint8_t*>(units),
                            static_cast<size_t>(units_written) * sizeof(*units));
      g_free(units);
    }
    g_clear_error(&error);
  }
  CoreApi().secure_zero(reinterpret_cast<uint8_t*>(text), text_length + 1);
  g_free(text);
  return status;
}

PasteOutcome PasteClipboard(const PasteConfiguration& configuration) {
  std::vector<gunichar2> units;
  const ClipboardReadStatus read_status =
      ReadClipboardUtf16(configuration.maximum_utf8_bytes, &units);
  if (read_status != ClipboardReadStatus::kCompleted) {
    switch (read_status) {
      case ClipboardReadStatus::kEmpty:
        return PasteOutcome{"empty"};
      case ClipboardReadStatus::kNonText:
        return PasteOutcome{"nonText"};
      case ClipboardReadStatus::kTooLarge:
        return PasteOutcome{"tooLarge"};
      case ClipboardReadStatus::kMalformed:
        return PasteOutcome{"malformed"};
      case ClipboardReadStatus::kUnavailable:
        return PasteOutcome{"unavailable"};
      case ClipboardReadStatus::kCompleted:
        break;
    }
  }
  size_t utf16_length = 0;
  size_t scalar_length = 0;
  size_t cursor = 0;
  const int32_t status = CoreApi().edit_credential_scalar_range(
      configuration.handle, static_cast<size_t>(configuration.start_scalar_offset),
      static_cast<size_t>(configuration.end_scalar_offset), units.data(), units.size(),
      &utf16_length, &scalar_length, &cursor);
  CoreApi().secure_zero(reinterpret_cast<uint8_t*>(units.data()),
                        units.size() * sizeof(gunichar2));
  if (status != 0) {
    PasteOutcome failure{status == 2 ? "tooLarge" : "invalid"};
    failure.native_code = status;
    failure.has_native_code = status != 2;
    return failure;
  }
  uint8_t kind = 0;
  uint8_t protection = 0;
  size_t utf8_length = 0;
  size_t metadata_utf16_length = 0;
  size_t metadata_scalar_length = 0;
  const int32_t metadata_status = CoreApi().credential_metadata(
      configuration.handle, &kind, &utf8_length, &metadata_utf16_length,
      &metadata_scalar_length, &protection);
  if (metadata_status != 0 || kind != 1 ||
      utf8_length > static_cast<size_t>(configuration.maximum_utf8_bytes) ||
      metadata_utf16_length != utf16_length ||
      metadata_scalar_length != scalar_length || cursor > scalar_length ||
      utf8_length > INT64_MAX || utf16_length > INT64_MAX ||
      scalar_length > INT64_MAX || cursor > INT64_MAX) {
    PasteOutcome failure{"invalid"};
    failure.native_code = metadata_status;
    failure.has_native_code = metadata_status != 0;
    return failure;
  }
  PasteOutcome success{"completed"};
  success.utf8_length = static_cast<int64_t>(utf8_length);
  success.utf16_length = static_cast<int64_t>(utf16_length);
  success.scalar_length = static_cast<int64_t>(scalar_length);
  success.cursor_scalar_offset = static_cast<int64_t>(cursor);
  success.has_metadata = true;
  return success;
}

int32_t ReadCredentialUtf8(uint64_t handle, gchar** output,
                           gsize* output_length) {
  if (output == nullptr || output_length == nullptr || !CoreApi().Load()) {
    return 10;
  }
  size_t length = 0;
  int32_t status = CoreApi().credential_utf16_length(handle, &length);
  if (status != 0 || length > static_cast<size_t>(kMaximumUtf8Bytes)) {
    return status == 0 ? 2 : status;
  }
  std::vector<gunichar2> units(length + 1, 0);
  status = CoreApi().credential_write_utf16(handle, units.data(), length);
  if (status != 0) {
    if (!units.empty()) {
      CoreApi().secure_zero(reinterpret_cast<uint8_t*>(units.data()),
                            units.size() * sizeof(gunichar2));
    }
    return status;
  }
  glong bytes_written = 0;
  GError* conversion_error = nullptr;
  gchar* text = g_utf16_to_utf8(units.data(), static_cast<glong>(length),
                                nullptr, &bytes_written, &conversion_error);
  if (!units.empty()) {
    CoreApi().secure_zero(reinterpret_cast<uint8_t*>(units.data()),
                          units.size() * sizeof(gunichar2));
  }
  if (text == nullptr || conversion_error != nullptr || bytes_written < 0) {
    if (text != nullptr) {
      g_free(text);
    }
    g_clear_error(&conversion_error);
    return 5;
  }
  *output = text;
  *output_length = static_cast<gsize>(bytes_written);
  return 0;
}

FlValue* NewNullableInt(bool present, int64_t value) {
  return present ? fl_value_new_int(value) : fl_value_new_null();
}

FlValue* EncodeCapabilities(bool available) {
  FlValue* result = fl_value_new_map();
  fl_value_set_string_take(result, "protocolVersion",
                           fl_value_new_int(kProtocolVersion));
  fl_value_set_string_take(result, "available", fl_value_new_bool(available));
  fl_value_set_string_take(result, "maxUtf8Bytes",
                           fl_value_new_int(kMaximumUtf8Bytes));
  return result;
}

FlValue* EncodeOutcome(const PromptOutcome& outcome) {
  FlValue* result = fl_value_new_map();
  fl_value_set_string_take(result, "protocolVersion",
                           fl_value_new_int(kProtocolVersion));
  fl_value_set_string_take(result, "status",
                           fl_value_new_string(outcome.status.c_str()));
  fl_value_set_string_take(
      result, "handle",
      NewNullableInt(outcome.has_handle, static_cast<int64_t>(outcome.handle)));
  fl_value_set_string_take(
      result, "utf16Length",
      NewNullableInt(outcome.has_metadata, outcome.utf16_length));
  fl_value_set_string_take(
      result, "protection",
      NewNullableInt(outcome.has_metadata, outcome.protection));
  fl_value_set_string_take(
      result, "nativeCode",
      NewNullableInt(outcome.has_native_code, outcome.native_code));
  return result;
}

FlValue* EncodeAction(const ActionOutcome& outcome) {
  FlValue* result = fl_value_new_map();
  fl_value_set_string_take(result, "protocolVersion",
                           fl_value_new_int(kProtocolVersion));
  fl_value_set_string_take(result, "status",
                           fl_value_new_string(outcome.status.c_str()));
  fl_value_set_string_take(
      result, "nativeCode",
      NewNullableInt(outcome.has_native_code, outcome.native_code));
  return result;
}

FlValue* EncodePaste(const PasteOutcome& outcome) {
  FlValue* result = fl_value_new_map();
  fl_value_set_string_take(result, "protocolVersion",
                           fl_value_new_int(kProtocolVersion));
  fl_value_set_string_take(result, "status",
                           fl_value_new_string(outcome.status.c_str()));
  fl_value_set_string_take(
      result, "utf8Length",
      NewNullableInt(outcome.has_metadata, outcome.utf8_length));
  fl_value_set_string_take(
      result, "utf16Length",
      NewNullableInt(outcome.has_metadata, outcome.utf16_length));
  fl_value_set_string_take(
      result, "scalarLength",
      NewNullableInt(outcome.has_metadata, outcome.scalar_length));
  fl_value_set_string_take(
      result, "cursorScalarOffset",
      NewNullableInt(outcome.has_metadata, outcome.cursor_scalar_offset));
  fl_value_set_string_take(
      result, "nativeCode",
      NewNullableInt(outcome.has_native_code, outcome.native_code));
  return result;
}

class SecurePrompt {
 public:
  SecurePrompt(GtkWindow* owner, const PromptConfiguration& configuration)
      : owner_(owner), configuration_(configuration) {}

  ~SecurePrompt() {
    if (handle_ != 0 && CoreApi().destroy_secret != nullptr) {
      CoreApi().destroy_secret(handle_);
    }
    if (dialog_ != nullptr) {
      gtk_widget_destroy(dialog_);
    }
  }

  PromptOutcome Run() {
    PromptOutcome failure;
    if (!CoreApi().Load()) {
      failure.status = "unavailable";
      return failure;
    }
    uint8_t protection = 0;
    const int32_t status = CoreApi().create_credential(
        nullptr, 0, configuration_.maximum_utf8_bytes, &handle_, &protection);
    if (status != 0 || handle_ == 0) {
      failure.status = status == kMemoryLockUnavailableCode
                           ? "lockUnavailable"
                           : "invalid";
      failure.native_code = status;
      failure.has_native_code = true;
      return failure;
    }
    protection_ = protection;
    CreateDialog();
    while (true) {
      const gint response = gtk_dialog_run(GTK_DIALOG(dialog_));
      if (response != GTK_RESPONSE_OK) {
        return PromptOutcome{};
      }
      if (configuration_.allow_empty || utf16_length_ != 0) {
        break;
      }
      ShowInvalid();
    }
    PromptOutcome accepted;
    accepted.status = "accepted";
    accepted.handle = handle_;
    accepted.utf16_length = static_cast<int64_t>(utf16_length_);
    accepted.protection = protection_;
    accepted.has_handle = true;
    accepted.has_metadata = true;
    handle_ = 0;
    return accepted;
  }

 private:
  static void InsertText(GtkEditable* editable, gchar* new_text,
                         gint new_text_length, gint* position,
                         gpointer user_data) {
    static_cast<SecurePrompt*>(user_data)->OnInsert(
        editable, new_text, new_text_length, position);
  }

  static void DeleteText(GtkEditable* editable, gint start, gint end,
                         gpointer user_data) {
    static_cast<SecurePrompt*>(user_data)->OnDelete(editable, start, end);
  }

  static gboolean FocusLost(GtkWidget*, GdkEventFocus*, gpointer user_data) {
    auto* prompt = static_cast<SecurePrompt*>(user_data);
    gtk_dialog_response(GTK_DIALOG(prompt->dialog_), GTK_RESPONSE_CANCEL);
    return FALSE;
  }

  static void BlockClipboardPaste(GtkEntry* entry, gpointer) {
    g_signal_stop_emission_by_name(entry, "paste-clipboard");
  }

  static void PasteButtonClicked(GtkButton*, gpointer user_data) {
    auto* entry = GTK_ENTRY(user_data);
    gtk_entry_grab_focus_without_selecting(entry);
    g_signal_emit_by_name(entry, "paste-clipboard");
  }

  static gboolean BlockPrimaryPaste(GtkWidget*, GdkEventButton* event, gpointer) {
    return event->button == GDK_BUTTON_MIDDLE;
  }

  void CreateDialog() {
    dialog_ = gtk_dialog_new_with_buttons(
        configuration_.title.c_str(), owner_,
        static_cast<GtkDialogFlags>(GTK_DIALOG_MODAL |
                                    GTK_DIALOG_DESTROY_WITH_PARENT),
        configuration_.cancel_label.c_str(), GTK_RESPONSE_CANCEL,
        configuration_.confirm_label.c_str(), GTK_RESPONSE_OK, nullptr);
    gtk_dialog_set_default_response(GTK_DIALOG(dialog_), GTK_RESPONSE_OK);
    gtk_window_set_resizable(GTK_WINDOW(dialog_), FALSE);

    GtkWidget* content = gtk_dialog_get_content_area(GTK_DIALOG(dialog_));
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    gtk_box_pack_start(GTK_BOX(content), box, TRUE, TRUE, 0);

    GtkWidget* message = gtk_label_new(configuration_.message.c_str());
    gtk_label_set_line_wrap(GTK_LABEL(message), TRUE);
    gtk_label_set_xalign(GTK_LABEL(message), 0.0F);
    gtk_box_pack_start(GTK_BOX(box), message, FALSE, FALSE, 0);

    entry_ = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(entry_), TRUE);
    gtk_entry_set_input_purpose(GTK_ENTRY(entry_), GTK_INPUT_PURPOSE_PASSWORD);
    gtk_entry_set_activates_default(GTK_ENTRY(entry_), TRUE);
    gtk_box_pack_start(GTK_BOX(box), entry_, FALSE, FALSE, 0);
    if (configuration_.payload) {
      if (configuration_.paste_label.empty()) {
        g_signal_connect(entry_, "paste-clipboard",
                         G_CALLBACK(BlockClipboardPaste), nullptr);
        g_signal_connect(entry_, "button-press-event",
                         G_CALLBACK(BlockPrimaryPaste), nullptr);
        gtk_drag_dest_unset(entry_);
      } else {
        GtkWidget* paste =
            gtk_button_new_with_label(configuration_.paste_label.c_str());
        gtk_widget_set_halign(paste, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), paste, FALSE, FALSE, 0);
        g_signal_connect(paste, "clicked", G_CALLBACK(PasteButtonClicked), entry_);
      }
    }

    invalid_label_ = gtk_label_new(configuration_.invalid_label.c_str());
    gtk_label_set_xalign(GTK_LABEL(invalid_label_), 0.0F);
    GtkStyleContext* context = gtk_widget_get_style_context(invalid_label_);
    gtk_style_context_add_class(context, GTK_STYLE_CLASS_ERROR);
    gtk_box_pack_start(GTK_BOX(box), invalid_label_, FALSE, FALSE, 0);
    gtk_widget_set_no_show_all(invalid_label_, TRUE);

    g_signal_connect(entry_, "insert-text", G_CALLBACK(InsertText), this);
    g_signal_connect(entry_, "delete-text", G_CALLBACK(DeleteText), this);
    g_signal_connect(dialog_, "focus-out-event", G_CALLBACK(FocusLost), this);
    gtk_widget_show_all(content);
    gtk_widget_hide(invalid_label_);
  }

  void OnInsert(GtkEditable* editable, const gchar* text, gint text_length,
                gint* position) {
    if (updating_mask_) {
      return;
    }
    g_signal_stop_emission_by_name(editable, "insert-text");
    if (text_length <= 0 || position == nullptr || *position < 0 ||
        static_cast<size_t>(*position) > scalar_length_ ||
        static_cast<size_t>(text_length) > configuration_.maximum_utf8_bytes ||
        !g_utf8_validate(text, text_length, nullptr)) {
      ShowInvalid();
      return;
    }

    glong units_written = 0;
    GError* conversion_error = nullptr;
    gunichar2* units = g_utf8_to_utf16(text, text_length, nullptr,
                                       &units_written, &conversion_error);
    if (units == nullptr || conversion_error != nullptr || units_written <= 0) {
      if (units != nullptr) {
        if (units_written > 0) {
          CoreApi().secure_zero(
              reinterpret_cast<uint8_t*>(units),
              static_cast<size_t>(units_written) * sizeof(*units));
        }
        g_free(units);
      }
      g_clear_error(&conversion_error);
      ShowInvalid();
      return;
    }

    size_t next_utf16_length = 0;
    size_t next_scalar_length = 0;
    size_t next_cursor = 0;
    const size_t insertion_point = static_cast<size_t>(*position);
    const int32_t status = CoreApi().edit_credential_scalar_range(
        handle_, insertion_point, insertion_point, units,
        static_cast<size_t>(units_written), &next_utf16_length,
        &next_scalar_length, &next_cursor);
    CoreApi().secure_zero(reinterpret_cast<uint8_t*>(units),
                          static_cast<size_t>(units_written) * sizeof(*units));
    g_free(units);
    if (status != 0) {
      ShowInvalid();
      return;
    }

    const glong inserted_scalars = g_utf8_strlen(text, text_length);
    if (inserted_scalars <= 0 || next_scalar_length > G_MAXINT ||
        next_cursor > next_scalar_length) {
      ShowInvalid();
      return;
    }
    const std::string mask(static_cast<size_t>(inserted_scalars), '*');
    updating_mask_ = true;
    gint mask_position = *position;
    gtk_editable_insert_text(editable, mask.data(),
                             static_cast<gint>(mask.size()), &mask_position);
    updating_mask_ = false;
    *position = static_cast<gint>(next_cursor);
    utf16_length_ = next_utf16_length;
    scalar_length_ = next_scalar_length;
    HideInvalid();
  }

  void OnDelete(GtkEditable* editable, gint start, gint end) {
    if (updating_mask_) {
      return;
    }
    g_signal_stop_emission_by_name(editable, "delete-text");
    if (end < 0) {
      end = static_cast<gint>(scalar_length_);
    }
    if (start < 0 || end < start || static_cast<size_t>(end) > scalar_length_) {
      ShowInvalid();
      return;
    }
    size_t next_utf16_length = 0;
    size_t next_scalar_length = 0;
    size_t next_cursor = 0;
    const int32_t status = CoreApi().edit_credential_scalar_range(
        handle_, static_cast<size_t>(start), static_cast<size_t>(end), nullptr,
        0, &next_utf16_length, &next_scalar_length, &next_cursor);
    if (status != 0) {
      ShowInvalid();
      return;
    }
    updating_mask_ = true;
    gtk_editable_delete_text(editable, start, end);
    updating_mask_ = false;
    gtk_editable_set_position(editable, static_cast<gint>(next_cursor));
    utf16_length_ = next_utf16_length;
    scalar_length_ = next_scalar_length;
    HideInvalid();
  }

  void ShowInvalid() {
    if (invalid_label_ != nullptr) {
      gtk_widget_show(invalid_label_);
    }
  }

  void HideInvalid() {
    if (invalid_label_ != nullptr) {
      gtk_widget_hide(invalid_label_);
    }
  }

  GtkWindow* owner_;
  const PromptConfiguration& configuration_;
  GtkWidget* dialog_ = nullptr;
  GtkWidget* entry_ = nullptr;
  GtkWidget* invalid_label_ = nullptr;
  uint64_t handle_ = 0;
  size_t utf16_length_ = 0;
  size_t scalar_length_ = 0;
  uint8_t protection_ = 0;
  bool updating_mask_ = false;
};

class SecureReveal {
 public:
  SecureReveal(GtkWindow* owner, const RevealConfiguration& configuration,
               gchar* text, gsize text_length)
      : owner_(owner),
        configuration_(configuration),
        text_(text),
        text_length_(text_length) {}

  ~SecureReveal() { Clear(); }

  ActionOutcome Run() {
    dialog_ = gtk_dialog_new_with_buttons(
        configuration_.title.c_str(), owner_,
        static_cast<GtkDialogFlags>(GTK_DIALOG_MODAL |
                                    GTK_DIALOG_DESTROY_WITH_PARENT),
        configuration_.dismiss_label.c_str(), GTK_RESPONSE_OK, nullptr);
    gtk_window_set_resizable(GTK_WINDOW(dialog_), FALSE);
    GtkWidget* content = gtk_dialog_get_content_area(GTK_DIALOG(dialog_));
    label_ = gtk_label_new(text_);
    gtk_label_set_line_wrap(GTK_LABEL(label_), TRUE);
    gtk_label_set_selectable(GTK_LABEL(label_), FALSE);
    gtk_label_set_xalign(GTK_LABEL(label_), 0.0F);
    gtk_container_set_border_width(GTK_CONTAINER(content), 16);
    gtk_container_add(GTK_CONTAINER(content), label_);
    g_signal_connect(dialog_, "focus-out-event", G_CALLBACK(FocusLost), this);
    gtk_widget_show_all(content);
    timeout_id_ = g_timeout_add_seconds(
        static_cast<guint>(configuration_.ttl_seconds), Expire, this);
    if (timeout_id_ == 0) {
      return ActionOutcome{"unavailable"};
    }
    const gint response = gtk_dialog_run(GTK_DIALOG(dialog_));
    return ActionOutcome{
        response == GTK_RESPONSE_OK ? "completed" : "cancelled"};
  }

 private:
  static gboolean Expire(gpointer user_data) {
    auto* reveal = static_cast<SecureReveal*>(user_data);
    reveal->timeout_id_ = 0;
    gtk_dialog_response(GTK_DIALOG(reveal->dialog_), GTK_RESPONSE_OK);
    return G_SOURCE_REMOVE;
  }

  static gboolean FocusLost(GtkWidget*, GdkEventFocus*, gpointer user_data) {
    auto* reveal = static_cast<SecureReveal*>(user_data);
    gtk_dialog_response(GTK_DIALOG(reveal->dialog_), GTK_RESPONSE_CANCEL);
    return FALSE;
  }

  void Clear() {
    if (timeout_id_ != 0) {
      g_source_remove(timeout_id_);
      timeout_id_ = 0;
    }
    if (label_ != nullptr) {
      gtk_label_set_text(GTK_LABEL(label_), "");
      label_ = nullptr;
    }
    if (dialog_ != nullptr) {
      gtk_widget_destroy(dialog_);
      dialog_ = nullptr;
    }
    if (text_ != nullptr) {
      CoreApi().secure_zero(reinterpret_cast<uint8_t*>(text_), text_length_ + 1);
      g_free(text_);
      text_ = nullptr;
      text_length_ = 0;
    }
  }

  GtkWindow* owner_;
  const RevealConfiguration& configuration_;
  GtkWidget* dialog_ = nullptr;
  GtkWidget* label_ = nullptr;
  gchar* text_ = nullptr;
  gsize text_length_ = 0;
  guint timeout_id_ = 0;
};

class LinuxClipboardLease;

struct ClipboardPayload {
  LinuxClipboardLease* owner = nullptr;
  gchar* text = nullptr;
  gsize length = 0;
};

class LinuxClipboardLease {
 public:
  ~LinuxClipboardLease() { ClearOwned(); }

  bool Write(const gchar* text, gsize length, int64_t ttl_seconds) {
    ClearOwned();
    if (text == nullptr || length == 0) {
      return false;
    }
    auto* payload = new ClipboardPayload();
    payload->owner = this;
    payload->text = static_cast<gchar*>(g_malloc(length + 1));
    payload->length = length;
    std::memcpy(payload->text, text, length);
    payload->text[length] = '\0';
    static GtkTargetEntry targets[] = {
        {const_cast<gchar*>("UTF8_STRING"), 0, 0},
        {const_cast<gchar*>("text/plain;charset=utf-8"), 0, 0},
        {const_cast<gchar*>("TEXT"), 0, 0},
    };
    clipboard_ = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    const gboolean accepted = gtk_clipboard_set_with_data(
        clipboard_, targets, G_N_ELEMENTS(targets), GetData, ClearData,
        payload);
    if (!accepted) {
      WipePayload(payload);
      clipboard_ = nullptr;
      return false;
    }
    active_ = true;
    timeout_id_ = g_timeout_add_seconds(static_cast<guint>(ttl_seconds),
                                        Expire, this);
    if (timeout_id_ == 0) {
      ClearOwned();
      return false;
    }
    return true;
  }

  void ClearOwned() {
    if (timeout_id_ != 0) {
      g_source_remove(timeout_id_);
      timeout_id_ = 0;
    }
    if (active_ && clipboard_ != nullptr) {
      active_ = false;
      gtk_clipboard_clear(clipboard_);
    }
    clipboard_ = nullptr;
  }

  void OwnershipLost() {
    active_ = false;
    clipboard_ = nullptr;
    if (timeout_id_ != 0) {
      g_source_remove(timeout_id_);
      timeout_id_ = 0;
    }
  }

 private:
  static void GetData(GtkClipboard*, GtkSelectionData* selection, guint,
                      gpointer user_data) {
    const auto* payload = static_cast<ClipboardPayload*>(user_data);
    gtk_selection_data_set_text(selection, payload->text,
                                static_cast<gint>(payload->length));
  }

  static void ClearData(GtkClipboard*, gpointer user_data) {
    auto* payload = static_cast<ClipboardPayload*>(user_data);
    payload->owner->OwnershipLost();
    WipePayload(payload);
  }

  static void WipePayload(ClipboardPayload* payload) {
    if (payload->text != nullptr) {
      CoreApi().secure_zero(reinterpret_cast<uint8_t*>(payload->text),
                            payload->length + 1);
      g_free(payload->text);
    }
    delete payload;
  }

  static gboolean Expire(gpointer user_data) {
    auto* lease = static_cast<LinuxClipboardLease*>(user_data);
    lease->timeout_id_ = 0;
    lease->ClearOwned();
    return G_SOURCE_REMOVE;
  }

  GtkClipboard* clipboard_ = nullptr;
  guint timeout_id_ = 0;
  bool active_ = false;
};

LinuxClipboardLease& ClipboardLease() {
  static LinuxClipboardLease lease;
  return lease;
}

bool IsProtocolVersionOnlyRequestValid(FlValue* arguments) {
  static const char* const kKeys[] = {"protocolVersion"};
  int64_t version = 0;
  return IsExactMap(arguments, kKeys, 1) &&
         IsExactInteger(fl_value_lookup_string(arguments, "protocolVersion"),
                        &version) &&
         version == kProtocolVersion;
}

void Respond(FlMethodCall* method_call, FlValue* value,
             uint64_t handle_to_destroy_on_failure = 0) {
  g_autoptr(GError) error = nullptr;
  if (!fl_method_call_respond_success(method_call, value, &error)) {
    if (handle_to_destroy_on_failure != 0 && CoreApi().destroy_secret != nullptr) {
      CoreApi().destroy_secret(handle_to_destroy_on_failure);
    }
    g_warning("Failed to send secure-secret response: %s", error->message);
  }
}

void MethodCall(FlMethodChannel*, FlMethodCall* method_call,
                gpointer user_data) {
  auto* state = static_cast<ChannelState*>(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  FlValue* arguments = fl_method_call_get_args(method_call);
  if (std::strcmp(method, "getCapabilities") == 0) {
    g_autoptr(FlValue) response = EncodeCapabilities(
        IsProtocolVersionOnlyRequestValid(arguments) && CoreApi().Load());
    Respond(method_call, response);
    return;
  }
  if (std::strcmp(method, "revealCredential") == 0) {
    if (state->prompt_active) {
      g_autoptr(FlValue) response = EncodeAction(ActionOutcome{"busy"});
      Respond(method_call, response);
      return;
    }
    RevealConfiguration configuration;
    if (!DecodeReveal(arguments, &configuration)) {
      g_autoptr(FlValue) response =
          EncodeAction(ActionOutcome{"unavailable"});
      Respond(method_call, response);
      return;
    }
    gchar* text = nullptr;
    gsize text_length = 0;
    const int32_t status =
        ReadCredentialUtf8(configuration.handle, &text, &text_length);
    ActionOutcome outcome;
    if (status == 0) {
      state->prompt_active = true;
      outcome = SecureReveal(state->owner, configuration, text, text_length).Run();
      state->prompt_active = false;
    } else {
      outcome.status = "invalid";
      outcome.native_code = status;
      outcome.has_native_code = true;
    }
    g_autoptr(FlValue) response = EncodeAction(outcome);
    Respond(method_call, response);
    return;
  }
  if (std::strcmp(method, "copyCredentialToClipboard") == 0) {
    if (state->prompt_active) {
      g_autoptr(FlValue) response = EncodeAction(ActionOutcome{"busy"});
      Respond(method_call, response);
      return;
    }
    ClipboardConfiguration configuration;
    if (!DecodeClipboard(arguments, &configuration)) {
      g_autoptr(FlValue) response =
          EncodeAction(ActionOutcome{"unavailable"});
      Respond(method_call, response);
      return;
    }
    gchar* text = nullptr;
    gsize text_length = 0;
    const int32_t status =
        ReadCredentialUtf8(configuration.handle, &text, &text_length);
    const bool written =
        status == 0 &&
        ClipboardLease().Write(text, text_length, configuration.ttl_seconds);
    if (text != nullptr) {
      CoreApi().secure_zero(reinterpret_cast<uint8_t*>(text), text_length + 1);
      g_free(text);
    }
    ActionOutcome outcome;
    outcome.status = written ? "completed" : "invalid";
    if (status != 0) {
      outcome.native_code = status;
      outcome.has_native_code = true;
    }
    g_autoptr(FlValue) response = EncodeAction(outcome);
    Respond(method_call, response);
    return;
  }
  if (std::strcmp(method, "pasteCredential") == 0) {
    if (state->prompt_active) {
      g_autoptr(FlValue) response = EncodePaste(PasteOutcome{"busy"});
      Respond(method_call, response);
      return;
    }
    PasteConfiguration configuration;
    if (!DecodePaste(arguments, &configuration)) {
      g_autoptr(FlValue) response = EncodePaste(PasteOutcome{"unavailable"});
      Respond(method_call, response);
      return;
    }
    state->prompt_active = true;
    PasteOutcome outcome = PasteClipboard(configuration);
    state->prompt_active = false;
    g_autoptr(FlValue) response = EncodePaste(outcome);
    Respond(method_call, response);
    return;
  }
  if (std::strcmp(method, "clearOwnedClipboard") == 0) {
    ActionOutcome outcome;
    if (IsProtocolVersionOnlyRequestValid(arguments)) {
      ClipboardLease().ClearOwned();
      outcome.status = "completed";
    } else {
      outcome.status = "invalid";
    }
    g_autoptr(FlValue) response = EncodeAction(outcome);
    Respond(method_call, response);
    return;
  }
  if (std::strcmp(method, "promptCredential") != 0 &&
      std::strcmp(method, "promptPayloadCredential") != 0) {
    fl_method_call_respond_not_implemented(method_call, nullptr);
    return;
  }
  if (state->prompt_active) {
    PromptOutcome busy;
    busy.status = "busy";
    g_autoptr(FlValue) response = EncodeOutcome(busy);
    Respond(method_call, response);
    return;
  }
  PromptConfiguration configuration;
  if (!DecodePrompt(arguments,
                    std::strcmp(method, "promptPayloadCredential") == 0,
                    &configuration)) {
    PromptOutcome unavailable;
    unavailable.status = "unavailable";
    g_autoptr(FlValue) response = EncodeOutcome(unavailable);
    Respond(method_call, response);
    return;
  }
  state->prompt_active = true;
  PromptOutcome outcome = SecurePrompt(state->owner, configuration).Run();
  state->prompt_active = false;
  g_autoptr(FlValue) response = EncodeOutcome(outcome);
  Respond(method_call, response, outcome.has_handle ? outcome.handle : 0);
}

void DestroyChannelState(gpointer data) {
  ClipboardLease().ClearOwned();
  delete static_cast<ChannelState*>(data);
}

}  // namespace

FlMethodChannel* secure_secret_channel_new(FlBinaryMessenger* messenger,
                                           GtkWindow* owner) {
  g_return_val_if_fail(FL_IS_BINARY_MESSENGER(messenger), nullptr);
  g_return_val_if_fail(GTK_IS_WINDOW(owner), nullptr);
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  FlMethodChannel* channel = fl_method_channel_new(
      messenger, kChannelName, FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      channel, MethodCall, new ChannelState(owner), DestroyChannelState);
  return channel;
}
