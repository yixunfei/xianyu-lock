#ifndef RUNNER_SECURE_SECRET_CHANNEL_H_
#define RUNNER_SECURE_SECRET_CHANNEL_H_

#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>

// Creates the handle-only secure-secret platform channel. The returned object
// is owned by the caller and must be released with g_object_unref().
FlMethodChannel* secure_secret_channel_new(FlBinaryMessenger* messenger,
                                           GtkWindow* owner);

#endif  // RUNNER_SECURE_SECRET_CHANNEL_H_
