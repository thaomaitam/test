#include <android/log.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <unordered_map>
#include "zygisk.hpp"
#include "dobby.h"
#include "json.hpp"

#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, "SpoofXManager", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "SpoofXManager", __VA_ARGS__)

#define CONFIG_PATH "/data/adb/modules/SpoofXManager/config.json"
#define CUSTOM_CONFIG_PATH "/data/adb/config.json"

namespace SpoofingManager {
    // Encapsulated static state for the current process
    static bool debugEnabled = false;
    static std::unordered_map<std::string, std::string> propertyOverrides;

    typedef void (*T_Callback)(void *, const char *, const char *, uint32_t);
    static T_Callback originalCallback = nullptr;
    static void (*originalSystemPropertyReadCallback)(prop_info *, T_Callback, void *) = nullptr;

    static void modifyCallback(void *cookie, const char *name, const char *value, uint32_t serial) {
        if (!cookie || !name || !value || !originalCallback) return;

        const char *oldValue = value;
        auto it = propertyOverrides.find(name);
        if (it != propertyOverrides.end()) {
            value = it->second.c_str();
            if (strcmp(oldValue, value) != 0) {
                LOGD("[%s]: %s -> %s", name, oldValue, value);
            }
        } else if (debugEnabled) {
            LOGD("[%s]: %s (unchanged)", name, oldValue);
        }
        return originalCallback(cookie, name, value, serial);
    }

    static void mySystemPropertyReadCallback(prop_info *pi, T_Callback callback, void *cookie) {
        if (pi && callback && cookie) originalCallback = callback;
        return originalSystemPropertyReadCallback(pi, modifyCallback, cookie);
    }

    static bool installHook() {
        void *ptr = DobbySymbolResolver(nullptr, "__system_property_read_callback");
        if (ptr && DobbyHook(ptr, (void *)mySystemPropertyReadCallback, (void **)&originalSystemPropertyReadCallback) == 0) {
            LOGD("Hooked __system_property_read_callback successfully at %p", ptr);
            return true;
        }
        LOGE("Failed to hook __system_property_read_callback!");
        return false;
    }
}

// Robust I/O helpers
static ssize_t xread(int fd, void *buffer, size_t count_to_read) {
    ssize_t total_read = 0;
    char *current_buf = static_cast<char *>(buffer);
    while (count_to_read > 0) {
        ssize_t ret = TEMP_FAILURE_RETRY(read(fd, current_buf, count_to_read));
        if (ret <= 0) return ret == 0 ? total_read : -1;
        current_buf += ret;
        total_read += ret;
        count_to_read -= ret;
    }
    return total_read;
}

static ssize_t xwrite(int fd, const void *buffer, size_t count_to_write) {
    ssize_t total_written = 0;
    const char *current_buf = static_cast<const char *>(buffer);
    while (count_to_write > 0) {
        ssize_t ret = TEMP_FAILURE_RETRY(write(fd, current_buf, count_to_write));
        if (ret < 0) return -1;
        current_buf += ret;
        total_written += ret;
        count_to_write -= ret;
    }
    return total_written;
}

// Data structure to hold device properties for spoofing.
struct DeviceConfig {
    bool spoofProps = true;
    bool spoofBuild = true;
    std::string brand, device, manufacturer, model, product, fingerprint, id, securityPatch, release, incremental, sdk;

    std::unordered_map<std::string, std::string> toPropertyMap() const {
        std::unordered_map<std::string, std::string> map;
        auto add = [&](const std::string& key, const std::string& value) {
            if (!value.empty()) map[key] = value;
        };
        add("ro.product.brand", brand);
        add("ro.product.device", device);
        add("ro.product.manufacturer", manufacturer);
        add("ro.product.model", model);
        add("ro.product.name", product);
        add("ro.build.fingerprint", fingerprint);
        add("ro.vendor.build.fingerprint", fingerprint);
        add("ro.build.id", id);
        add("ro.build.version.security_patch", securityPatch);
        add("ro.vendor.build.security_patch", securityPatch);
        add("ro.build.version.release", release);
        add("ro.build.version.incremental", incremental);
        add("ro.product.first_api_level", sdk);
        add("ro.vendor.api_level", sdk);
        return map;
    }
};

class SpoofXManagerEnhanced : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *_api, JNIEnv *_env) override {
        this->api = _api;
        this->env = _env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        const char* niceNameCStr = env->GetStringUTFChars(args->nice_name, nullptr);
        if (!niceNameCStr) { dlclose(); return; }
        std::string niceName(niceNameCStr);
        env->ReleaseStringUTFChars(args->nice_name, niceNameCStr);

        if (niceName == "system_server") { dlclose(); return; }

        if (!extractPackageName(args->app_data_dir)) { dlclose(); return; }

        int fd = api->connectCompanion();
        std::string jsonStr;
        if (fd >= 0) {
            size_t jsonSize = 0;
            if (xread(fd, &jsonSize, sizeof(size_t)) == sizeof(size_t) && jsonSize > 0) {
                jsonStr.resize(jsonSize);
                if (xread(fd, jsonStr.data(), jsonSize) != static_cast<ssize_t>(jsonSize)) {
                    jsonStr.clear();
                }
            }
            close(fd);
        }

        if (jsonStr.empty() || !parseConfiguration(jsonStr)) {
            dlclose();
            return;
        }

        isConfigured = true;
        api->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {
        if (!isConfigured) { dlclose(); return; }
        LOGD("Applying spoofing for package: %s", packageName.c_str());

        if (loadedConfig.spoofBuild) updateBuildFields(loadedConfig);
        if (loadedConfig.spoofProps) {
            SpoofingManager::propertyOverrides = loadedConfig.toPropertyMap();
            if (!SpoofingManager::installHook()) { dlclose(); return; }
        }
        dlclose();
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs*) override { dlclose(); }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    std::string packageName;
    DeviceConfig loadedConfig;
    bool isConfigured = false;

    void dlclose() { api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY); }

    bool extractPackageName(jstring appDataDir) {
        if (!appDataDir) return false;
        const char* dir = env->GetStringUTFChars(appDataDir, nullptr);
        if (!dir) return false;
        std::string dataDir(dir);
        env->ReleaseStringUTFChars(appDataDir, dir);

        size_t pos = dataDir.rfind('/');
        if (pos == std::string::npos) return false;

        packageName = dataDir.substr(pos + 1);
        pos = packageName.find(':');
        if (pos != std::string::npos) packageName = packageName.substr(0, pos);
        return !packageName.empty();
    }
    
    // --- HÀM QUAN TRỌNG NHẤT - ĐÃ VIẾT LẠI HOÀN TOÀN ---
    bool parseConfiguration(const std::string& jsonStr) {
        auto json = nlohmann::json::parse(jsonStr, nullptr, false, true);
        if (json.is_discarded()) {
            LOGE("JSON configuration is malformed.");
            return false;
        }
        
        std::string groupName;
        const std::string pkgsPrefix = "PACKAGES_";
        const std::string deviceSuffix = "_DEVICE";

        // Bước 1: Tìm nhóm mà ứng dụng này thuộc về
        for (const auto& [key, value] : json.items()) {
            if (key.rfind(pkgsPrefix, 0) == 0 && key.size() > pkgsPrefix.size() && !key.ends_with(deviceSuffix)) {
                if (!value.is_array()) continue;
                for (const auto& pkg : value) {
                    if (pkg.is_string() && pkg.get<std::string>() == packageName) {
                        groupName = key.substr(pkgsPrefix.length());
                        break;
                    }
                }
            }
            if (!groupName.empty()) break;
        }

        if (groupName.empty()) return false;
        
        LOGD("Found package %s in group '%s'", packageName.c_str(), groupName.c_str());

        // Bước 2: Tải cấu hình thiết bị cho nhóm đó
        const std::string deviceKey = pkgsPrefix + groupName + deviceSuffix;
        if (!json.contains(deviceKey)) {
            LOGE("Device config key '%s' not found.", deviceKey.c_str());
            return false;
        }

        auto& cfg = json[deviceKey];
        if (!cfg.is_object()) {
            LOGE("Device config for key '%s' is not an object.", deviceKey.c_str());
            return false;
        }

        auto getString = [&](const char* key) { return cfg.value(key, ""); };
        
        // Đọc các giá trị từ JSON (UPPER_SNAKE_CASE) và gán vào struct (camelCase)
        loadedConfig.brand = getString("BRAND");
        loadedConfig.device = getString("DEVICE");
        loadedConfig.manufacturer = getString("MANUFACTURER");
        loadedConfig.model = getString("MODEL");
        loadedConfig.product = getString("PRODUCT");
        loadedConfig.fingerprint = getString("FINGERPRINT");
        loadedConfig.id = getString("ID");
        loadedConfig.securityPatch = getString("SECURITY_PATCH");
        loadedConfig.release = getString("RELEASE");
        loadedConfig.incremental = getString("INCREMENTAL");
        loadedConfig.sdk = getString("SDK");

        // Các cờ này không có trong định dạng của main.cpp nên ta mặc định là true
        loadedConfig.spoofProps = true;
        loadedConfig.spoofBuild = true;
        
        return true;
    }

    void updateBuildFields(const DeviceConfig& config) {
        if (!env) return;
        jclass buildClass = env->FindClass("android/os/Build");
        if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
        jclass versionClass = env->FindClass("android/os/Build$VERSION");
        if (env->ExceptionCheck()) { env->ExceptionClear(); return; }

        auto setField = [&](jclass clazz, const char* name, const std::string& value) {
            if (value.empty() || !clazz) return;
            jfieldID fieldID = env->GetStaticFieldID(clazz, name, "Ljava/lang/String;");
            if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
            jstring jValue = env->NewStringUTF(value.c_str());
            env->SetStaticObjectField(clazz, fieldID, jValue);
            env->DeleteLocalRef(jValue);
            if (env->ExceptionCheck()) { env->ExceptionClear(); }
        };

        setField(buildClass, "BRAND", config.brand);
        setField(buildClass, "DEVICE", config.device);
        setField(buildClass, "MANUFACTURER", config.manufacturer);
        setField(buildClass, "MODEL", config.model);
        setField(buildClass, "PRODUCT", config.product);
        setField(buildClass, "FINGERPRINT", config.fingerprint);
        setField(buildClass, "ID", config.id);
        setField(versionClass, "RELEASE", config.release);
        setField(versionClass, "INCREMENTAL", config.incremental);
        setField(versionClass, "SECURITY_PATCH", config.securityPatch);
    }
};

static std::vector<char> readFile(const char *path) { /* ... implementation unchanged ... */ }
static void companion(int fd) { /* ... implementation unchanged ... */ }

REGISTER_ZYGISK_MODULE(SpoofXManagerEnhanced)
REGISTER_ZYGISK_COMPANION(companion)