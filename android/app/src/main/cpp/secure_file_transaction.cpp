#include <jni.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr jint kMutationDurable = 0;
constexpr jint kConflict = 1;
constexpr jint kSourceRejected = 2;
constexpr jint kMutationIndeterminate = 3;
constexpr jint kUnavailable = 4;

constexpr jint kOpenConflict = -1;
constexpr jint kOpenUnavailable = -2;
constexpr jint kOpenRejected = -3;

class WipedString final {
 public:
  WipedString() = default;

  ~WipedString() {
    std::fill(value.begin(), value.end(), '\0');
  }

  WipedString(const WipedString&) = delete;
  WipedString& operator=(const WipedString&) = delete;

  std::string value;
};

class ScopedFd final {
 public:
  explicit ScopedFd(int descriptor) : descriptor_(descriptor) {}
  ~ScopedFd() {
    if (descriptor_ >= 0) {
      close(descriptor_);
    }
  }

  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;

  [[nodiscard]] int get() const { return descriptor_; }
  [[nodiscard]] int release() {
    const int value = descriptor_;
    descriptor_ = -1;
    return value;
  }

 private:
  int descriptor_;
};

bool read_utf8_bytes(JNIEnv* environment,
                     jbyteArray bytes,
                     WipedString* output) {
  if (bytes == nullptr) {
    return false;
  }
  const jsize length = environment->GetArrayLength(bytes);
  if (length <= 0 || length > 16384) {
    return false;
  }
  output->value.resize(static_cast<std::size_t>(length));
  environment->GetByteArrayRegion(
      bytes, 0, length,
      reinterpret_cast<jbyte*>(output->value.data()));
  return !environment->ExceptionCheck();
}

bool split_absolute_components(const std::string& path,
                               std::vector<std::string>* components) {
  if (path.empty() || path.front() != '/' ||
      path.find('\0') != std::string::npos) {
    return false;
  }
  if (path == "/") {
    return true;
  }
  if (path.back() == '/') {
    return false;
  }
  std::size_t start = 1;
  while (start < path.size()) {
    const std::size_t separator = path.find('/', start);
    const std::size_t end =
        separator == std::string::npos ? path.size() : separator;
    const std::string component = path.substr(start, end - start);
    if (component.empty() || component == "." || component == "..") {
      return false;
    }
    components->push_back(component);
    if (separator == std::string::npos) {
      break;
    }
    start = separator + 1;
  }
  return true;
}

bool split_relative_leaf(const std::string& path,
                         std::vector<std::string>* parents,
                         std::string* leaf) {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find('\0') != std::string::npos) {
    return false;
  }
  std::size_t start = 0;
  while (start < path.size()) {
    const std::size_t separator = path.find('/', start);
    const std::size_t end =
        separator == std::string::npos ? path.size() : separator;
    const std::string component = path.substr(start, end - start);
    if (component.empty() || component == "." || component == "..") {
      return false;
    }
    if (separator == std::string::npos) {
      *leaf = component;
      return true;
    }
    parents->push_back(component);
    start = separator + 1;
  }
  return false;
}

int open_trusted_directory(const std::string& root_path,
                           const std::vector<std::string>& relative_parents) {
  std::vector<std::string> root_components;
  if (!split_absolute_components(root_path, &root_components)) {
    errno = EINVAL;
    return -1;
  }
  // Android exposes app-private storage through aliases such as
  // /data/user/0 while canonical paths resolve to /data/data. Open the
  // trusted Context root as a whole so the OS can resolve that system alias;
  // O_NOFOLLOW still rejects a symlink at the root itself. Every path below
  // this descriptor is opened component-by-component with O_NOFOLLOW.
  int directory = open(root_path.c_str(),
                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (directory < 0) {
    return -1;
  }
  for (const std::string& component : relative_parents) {
    const int next = openat(directory, component.c_str(),
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const int saved_errno = errno;
    close(directory);
    if (next < 0) {
      errno = saved_errno;
      return -1;
    }
    directory = next;
  }
  return directory;
}

jint open_failure_status(int error, bool exclusive_create) {
  if ((exclusive_create && error == EEXIST) || error == ENOENT ||
      error == ELOOP || error == ENOTDIR) {
    return kOpenConflict;
  }
  return kOpenUnavailable;
}

jint open_trusted_file(const std::string& root_path,
                       const std::string& relative_path,
                       bool exclusive_create) {
  std::vector<std::string> parents;
  std::string leaf;
  if (!split_relative_leaf(relative_path, &parents, &leaf)) {
    return kOpenRejected;
  }
  const ScopedFd directory(open_trusted_directory(root_path, parents));
  if (directory.get() < 0) {
    return open_failure_status(errno, exclusive_create);
  }
  const int flags = exclusive_create
                        ? O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC
                        : O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
  const int descriptor =
      openat(directory.get(), leaf.c_str(), flags, exclusive_create ? 0600 : 0);
  if (descriptor < 0) {
    return open_failure_status(errno, exclusive_create);
  }
  ScopedFd owned_descriptor(descriptor);
  struct stat descriptor_stat {};
  if (fstat(owned_descriptor.get(), &descriptor_stat) != 0 ||
      !S_ISREG(descriptor_stat.st_mode) ||
      (exclusive_create && descriptor_stat.st_size != 0)) {
    return kOpenUnavailable;
  }
  return owned_descriptor.release();
}

bool same_identity(const struct stat& value,
                   jlong expected_device,
                   jlong expected_inode,
                   jlong expected_length) {
  return S_ISREG(value.st_mode) &&
         static_cast<std::uint64_t>(value.st_dev) ==
             static_cast<std::uint64_t>(expected_device) &&
         static_cast<std::uint64_t>(value.st_ino) ==
             static_cast<std::uint64_t>(expected_inode) &&
         value.st_size == expected_length;
}

jint verify_identity(const std::string& root_path,
                     const std::string& relative_path,
                     jlong expected_device,
                     jlong expected_inode,
                     jlong expected_length) {
  std::vector<std::string> parents;
  std::string leaf;
  if (!split_relative_leaf(relative_path, &parents, &leaf) ||
      expected_device < 0 || expected_inode < 0 || expected_length < 0) {
    return kSourceRejected;
  }
  const ScopedFd directory(open_trusted_directory(root_path, parents));
  if (directory.get() < 0) {
    return kUnavailable;
  }
  struct stat source_stat {};
  if (fstatat(directory.get(), leaf.c_str(), &source_stat,
              AT_SYMLINK_NOFOLLOW) != 0 ||
      !same_identity(source_stat, expected_device, expected_inode,
                     expected_length)) {
    return kSourceRejected;
  }
  return kMutationDurable;
}

jint rename_no_replace(const std::string& root_path,
                       const std::string& source_relative_path,
                       const std::string& target_relative_path,
                       jlong expected_device,
                       jlong expected_inode,
                       jlong expected_length) {
  std::vector<std::string> source_parents;
  std::vector<std::string> target_parents;
  std::string source_leaf;
  std::string target_leaf;
  if (!split_relative_leaf(source_relative_path, &source_parents,
                           &source_leaf) ||
      !split_relative_leaf(target_relative_path, &target_parents,
                           &target_leaf) ||
      source_parents != target_parents || source_leaf == target_leaf ||
      expected_device < 0 || expected_inode < 0 || expected_length <= 0) {
    return kSourceRejected;
  }

  const ScopedFd directory(open_trusted_directory(root_path, source_parents));
  if (directory.get() < 0) {
    return kUnavailable;
  }

  struct stat source_stat {};
  if (fstatat(directory.get(), source_leaf.c_str(), &source_stat,
              AT_SYMLINK_NOFOLLOW) != 0 ||
      !same_identity(source_stat, expected_device, expected_inode,
                     expected_length)) {
    return kSourceRejected;
  }

  struct stat target_stat {};
  if (fstatat(directory.get(), target_leaf.c_str(), &target_stat,
              AT_SYMLINK_NOFOLLOW) == 0) {
    return kConflict;
  }
  if (errno != ENOENT) {
    return kUnavailable;
  }

#if defined(__NR_renameat2)
  if (syscall(__NR_renameat2, directory.get(), source_leaf.c_str(),
              directory.get(), target_leaf.c_str(), RENAME_NOREPLACE) != 0) {
    if (errno == EEXIST) {
      return kConflict;
    }
    if (errno == ENOENT) {
      return kSourceRejected;
    }
    return kUnavailable;
  }
#else
  return kUnavailable;
#endif

  struct stat committed_stat {};
  if (fstatat(directory.get(), target_leaf.c_str(), &committed_stat,
              AT_SYMLINK_NOFOLLOW) != 0 ||
      !same_identity(committed_stat, expected_device, expected_inode,
                     expected_length)) {
    return kMutationIndeterminate;
  }
  struct stat stale_source_stat {};
  errno = 0;
  if (fstatat(directory.get(), source_leaf.c_str(), &stale_source_stat,
              AT_SYMLINK_NOFOLLOW) == 0 ||
      errno != ENOENT) {
    return kMutationIndeterminate;
  }
  if (fsync(directory.get()) != 0) {
    return kMutationIndeterminate;
  }
  return kMutationDurable;
}

jint unlink_identity(const std::string& root_path,
                     const std::string& relative_path,
                     jlong expected_device,
                     jlong expected_inode,
                     jlong expected_length) {
  std::vector<std::string> parents;
  std::string leaf;
  if (!split_relative_leaf(relative_path, &parents, &leaf) ||
      expected_device < 0 || expected_inode < 0 || expected_length < 0) {
    return kSourceRejected;
  }

  const ScopedFd directory(open_trusted_directory(root_path, parents));
  if (directory.get() < 0) {
    return kUnavailable;
  }
  struct stat source_stat {};
  if (fstatat(directory.get(), leaf.c_str(), &source_stat,
              AT_SYMLINK_NOFOLLOW) != 0 ||
      !same_identity(source_stat, expected_device, expected_inode,
                     expected_length)) {
    return kSourceRejected;
  }

  if (unlinkat(directory.get(), leaf.c_str(), 0) != 0) {
    return errno == ENOENT ? kSourceRejected : kUnavailable;
  }

  struct stat residual_stat {};
  errno = 0;
  if (fstatat(directory.get(), leaf.c_str(), &residual_stat,
              AT_SYMLINK_NOFOLLOW) == 0 ||
      errno != ENOENT) {
    return kMutationIndeterminate;
  }
  if (fsync(directory.get()) != 0) {
    return kMutationIndeterminate;
  }
  return kMutationDurable;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_app_vocabulary_cipher_1vault_1toolbox_PasswordVaultSecureDirectoryNative_openTrustedExclusive(
    JNIEnv* environment,
    jclass,
    jbyteArray root_path_utf8,
    jbyteArray relative_path_utf8) {
  WipedString root;
  WipedString relative;
  if (!read_utf8_bytes(environment, root_path_utf8, &root) ||
      !read_utf8_bytes(environment, relative_path_utf8, &relative)) {
    return kOpenUnavailable;
  }
  return open_trusted_file(root.value, relative.value, true);
}

extern "C" JNIEXPORT jint JNICALL
Java_app_vocabulary_cipher_1vault_1toolbox_PasswordVaultSecureDirectoryNative_openTrustedExisting(
    JNIEnv* environment,
    jclass,
    jbyteArray root_path_utf8,
    jbyteArray relative_path_utf8) {
  WipedString root;
  WipedString relative;
  if (!read_utf8_bytes(environment, root_path_utf8, &root) ||
      !read_utf8_bytes(environment, relative_path_utf8, &relative)) {
    return kOpenUnavailable;
  }
  return open_trusted_file(root.value, relative.value, false);
}

extern "C" JNIEXPORT void JNICALL
Java_app_vocabulary_cipher_1vault_1toolbox_PasswordVaultSecureDirectoryNative_closeTrustedDescriptor(
    JNIEnv*,
    jclass,
    jint descriptor) {
  if (descriptor >= 0) {
    close(descriptor);
  }
}

extern "C" JNIEXPORT jint JNICALL
Java_app_vocabulary_cipher_1vault_1toolbox_PasswordVaultSecureDirectoryNative_verifyTrustedIdentity(
    JNIEnv* environment,
    jclass,
    jbyteArray root_path_utf8,
    jbyteArray relative_path_utf8,
    jlong expected_device,
    jlong expected_inode,
    jlong expected_length) {
  WipedString root;
  WipedString relative;
  if (!read_utf8_bytes(environment, root_path_utf8, &root) ||
      !read_utf8_bytes(environment, relative_path_utf8, &relative)) {
    return kUnavailable;
  }
  return verify_identity(root.value, relative.value, expected_device,
                         expected_inode, expected_length);
}

extern "C" JNIEXPORT jint JNICALL
Java_app_vocabulary_cipher_1vault_1toolbox_PasswordVaultSecureDirectoryNative_renameNoReplace(
    JNIEnv* environment,
    jclass,
    jbyteArray root_path_utf8,
    jbyteArray source_relative_path_utf8,
    jbyteArray target_relative_path_utf8,
    jlong expected_device,
    jlong expected_inode,
    jlong expected_length) {
  WipedString root;
  WipedString source;
  WipedString target;
  if (!read_utf8_bytes(environment, root_path_utf8, &root) ||
      !read_utf8_bytes(environment, source_relative_path_utf8, &source) ||
      !read_utf8_bytes(environment, target_relative_path_utf8, &target)) {
    return kUnavailable;
  }
  return rename_no_replace(root.value, source.value, target.value,
                           expected_device, expected_inode, expected_length);
}

extern "C" JNIEXPORT jint JNICALL
Java_app_vocabulary_cipher_1vault_1toolbox_PasswordVaultSecureDirectoryNative_unlinkIdentity(
    JNIEnv* environment,
    jclass,
    jbyteArray root_path_utf8,
    jbyteArray relative_path_utf8,
    jlong expected_device,
    jlong expected_inode,
    jlong expected_length) {
  WipedString root;
  WipedString relative;
  if (!read_utf8_bytes(environment, root_path_utf8, &root) ||
      !read_utf8_bytes(environment, relative_path_utf8, &relative)) {
    return kUnavailable;
  }
  return unlink_identity(root.value, relative.value, expected_device,
                         expected_inode, expected_length);
}
