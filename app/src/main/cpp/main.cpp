// System headers
#include <android/log.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>

// C++ STL headers
#include <string>
#include <vector>
#include <unordered_map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <atomic>
#include <optional>
#include <algorithm>
#include <chrono>
#include <thread>
#include <random>
#include <fstream>
#include <sstream>
#include <array>
#include <string_view>

// Project headers
#include "zygisk.hpp"
#include "dobby.h"
#include "json.hpp"

// Logging macros
#define LOG_TAG "SpoofXManager"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// Configuration paths (used by companion only)
#define PRIMARY_CONFIG "/data/adb/modules/spoofxmanager/config.json"
#define SECONDARY_CONFIG "/data/adb/spoofxmanager.json"

// Constants
#define PROP_VALUE_MAX 92
#define MAX_CONFIG_SIZE (1024 * 1024) // 1MB max config size

// Type definitions
typedef struct prop_info prop_info;
typedef void (*T_Callback)(void *, const char *, const char *, uint32_t);

namespace SpoofXManager {

// Module-wide debug flag, controlled by JSON config
static bool debugEnabled = false;

/**
 * Robust I/O helpers with TEMP_FAILURE_RETRY
 */
static ssize_t xread(int fd, void *buffer, size_t count_to_read) {
    ssize_t total_read = 0;
    char *current_buf = static_cast<char *>(buffer);
    size_t remaining_bytes = count_to_read;

    while (remaining_bytes > 0) {
        ssize_t ret = TEMP_FAILURE_RETRY(read(fd, current_buf, remaining_bytes));
        if (ret < 0) return -1;
        if (ret == 0) break;
        current_buf += ret;
        total_read += ret;
        remaining_bytes -= ret;
    }
    return total_read;
}

static ssize_t xwrite(int fd, const void *buffer, size_t count_to_write) {
    ssize_t total_written = 0;
    const char *current_buf = static_cast<const char *>(buffer);
    size_t remaining_bytes = count_to_write;

    while (remaining_bytes > 0) {
        ssize_t ret = TEMP_FAILURE_RETRY(write(fd, current_buf, remaining_bytes));
        if (ret < 0) return -1;
        if (ret == 0) break;
        current_buf += ret;
        total_written += ret;
        remaining_bytes -= ret;
    }
    return total_written;
}

/**
 * Enhanced Property Spoofer with simplified, integrated hooking
 */
class PropertySpoofer {
public:
    using PropertyMap = std::unordered_map<std::string, std::string>;

private:
    PropertyMap overrides;
    mutable std::shared_mutex mapMutex;
    std::atomic<bool> antiDetectionEnabled{true};

    // Callback wrapper for thread-safe handling
    struct CallbackWrapper {
        T_Callback originalCallback;
        void *originalCookie;
        PropertySpoofer *spoofer;
    };

    // Original function pointers
    static T_Callback originalSystemPropertyReadCallback;
    static int (*originalSystemPropertyGet)(const char*, char*);

    // Anti-detection random delay generators
    mutable std::mt19937 rng{std::random_device{}()};
    mutable std::uniform_int_distribution<> baseDelay{0, 50};
    mutable std::exponential_distribution<> spikeDelay{10.0};

    PropertySpoofer() = default;

public:
    static PropertySpoofer& getInstance() {
        static PropertySpoofer instance;
        return instance;
    }

    void addOverrides(const PropertyMap& newOverrides) {
        std::unique_lock lock(mapMutex);
        overrides.insert(newOverrides.begin(), newOverrides.end());
        LOGD("Added %zu property overrides", newOverrides.size());
    }

    std::optional<std::string> getOverride(const std::string_view& name) const {
        std::shared_lock lock(mapMutex);
        auto it = overrides.find(std::string(name));
        if (it != overrides.end()) {
            return it->second;
        }
        return std::nullopt;
    }
    
    void applyAntiDetection() const {
        if (!antiDetectionEnabled) return;
        
        int totalDelay = baseDelay(rng) + static_cast<int>(spikeDelay(rng));
        totalDelay = std::min(totalDelay, 200); // Cap at 200μs
        std::this_thread::sleep_for(std::chrono::microseconds(totalDelay));
    }

    void setAntiDetection(bool enabled) {
        antiDetectionEnabled = enabled;
    }

    static void modifyCallback(void *cookie, const char *name, const char *value, uint32_t serial) {
        if (!cookie || !name || !value || !originalSystemPropertyReadCallback) return;
        
        const char* oldValue = value;
        auto& spoofer = getInstance();
        auto overrideValue = spoofer.getOverride(name);

        if (overrideValue.has_value()) {
            value = overrideValue->c_str();
            spoofer.applyAntiDetection();
            if (debugEnabled) LOGD("[%s]: %s -> %s", name, oldValue, value);
        }

        originalSystemPropertyReadCallback(cookie, name, value, serial);
    }

    static void mySystemPropertyReadCallback(prop_info *pi, T_Callback callback, void *cookie) {
        originalSystemPropertyReadCallback = callback;
        return originalSystemPropertyReadCallback(pi, modifyCallback, cookie);
    }

    static int mySystemPropertyGet(const char* name, char* value) {
        if (name && value) {
            auto& spoofer = getInstance();
            auto overrideValue = spoofer.getOverride(name);
            if (overrideValue.has_value()) {
                strncpy(value, overrideValue->c_str(), PROP_VALUE_MAX - 1);
                value[PROP_VALUE_MAX - 1] = '\0';
                spoofer.applyAntiDetection();
                if (debugEnabled) LOGD("Spoofed __system_property_get: %s = %s", name, value);
                return static_cast<int>(strlen(value));
            }
        }
        return originalSystemPropertyGet ? originalSystemPropertyGet(name, value) : -1;
    }

    bool installHooks() {
        void* callbackAddr = DobbySymbolResolver(nullptr, "__system_property_read_callback");
        if (callbackAddr) {
            DobbyHook(callbackAddr, (void *)mySystemPropertyReadCallback, (void **)&originalSystemPropertyReadCallback);
            LOGD("Hooked __system_property_read_callback at %p", callbackAddr);
        } else {
            LOGE("Failed to hook __system_property_read_callback");
            return false;
        }

        void* getAddr = DobbySymbolResolver(nullptr, "__system_property_get");
        if (getAddr) {
            DobbyHook(getAddr, (void*)mySystemPropertyGet, (void**)&originalSystemPropertyGet);
            LOGD("Hooked __system_property_get at %p", getAddr);
        } else {
            LOGE("Failed to hook __system_property_get");
            return false;
        }
        
        return true;
    }
};

// Static definitions
T_Callback PropertySpoofer::originalSystemPropertyReadCallback = nullptr;
int (*PropertySpoofer::originalSystemPropertyGet)(const char*, char*) = nullptr;

/**
 * Device Configuration matching JSON structure
 */
struct DeviceConfig {
    std::string brand, device, manufacturer, model, fingerprint, product;
    std::string securityPatch, sdk, release, incremental, id, display, bootloader, hardware, board;
    
    bool spoofProps = true;
    bool spoofBuild = true;
    bool antiDetection = true;

    PropertySpoofer::PropertyMap toPropertyMap() const {
        PropertySpoofer::PropertyMap map;
        
        auto add = [&](const std::string& key, const std::string& value) {
            if (!value.empty()) map[key] = value;
        };
        
        add("ro.product.brand", brand);
        add("ro.product.device", device);
        add("ro.product.manufacturer", manufacturer);
        add("ro.product.model", model);
        add("ro.product.name", product);
        add("ro.build.fingerprint", fingerprint);
        add("ro.vendor.build.fingerprint", fingerprint); // Common variant
        add("ro.build.version.security_patch", securityPatch);
        add("ro.build.version.sdk", sdk);
        add("ro.product.first_api_level", sdk);
        add("ro.build.version.release", release);
        add("ro.build.version.release_or_codename", release);
        add("ro.build.version.incremental", incremental);
        add("ro.build.id", id);
        add("ro.build.display.id", display);
        add("ro.bootloader", bootloader);
        add("ro.hardware", hardware);
        add("ro.product.board", board);
        
        return map;
    }
};

/**
 * Build Field Manager for JNI updates
 */
class BuildFieldManager {
private:
    JNIEnv* env;
    jclass buildClassGlobal = nullptr;
    jclass versionClassGlobal = nullptr;
    
public:
    explicit BuildFieldManager(JNIEnv* jniEnv) : env(jniEnv) {
        if (!env) return;

        jclass buildLocal = env->FindClass("android/os/Build");
        if (buildLocal) {
            buildClassGlobal = static_cast<jclass>(env->NewGlobalRef(buildLocal));
            env->DeleteLocalRef(buildLocal);
        } else {
            LOGE("Failed to find android/os/Build class");
            env->ExceptionClear();
        }

        jclass versionLocal = env->FindClass("android/os/Build$VERSION");
        if (versionLocal) {
            versionClassGlobal = static_cast<jclass>(env->NewGlobalRef(versionLocal));
            env->DeleteLocalRef(versionLocal);
        } else {
            LOGE("Failed to find android/os/Build$VERSION class");
            env->ExceptionClear();
        }
    }
    
    ~BuildFieldManager() {
        if (env) {
            if (buildClassGlobal) env->DeleteGlobalRef(buildClassGlobal);
            if (versionClassGlobal) env->DeleteGlobalRef(versionClassGlobal);
        }
    }
    
    void updateFields(const DeviceConfig& config) {
        if (!buildClassGlobal || !versionClassGlobal) return;

        LOGD("Updating Build fields via JNI");
        
        auto setStringField = [this](jclass clazz, const char* name, const std::string& value) {
            if (value.empty()) return;
            jfieldID field = env->GetStaticFieldID(clazz, name, "Ljava/lang/String;");
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                return;
            }
            jstring jValue = env->NewStringUTF(value.c_str());
            env->SetStaticObjectField(clazz, field, jValue);
            env->DeleteLocalRef(jValue);
            if (debugEnabled) LOGD("Set Build.%s = %s", name, value.c_str());
        };

        setStringField(buildClassGlobal, "BRAND", config.brand);
        setStringField(buildClassGlobal, "DEVICE", config.device);
        setStringField(buildClassGlobal, "MANUFACTURER", config.manufacturer);
        setStringField(buildClassGlobal, "MODEL", config.model);
        setStringField(buildClassGlobal, "PRODUCT", config.product);
        setStringField(buildClassGlobal, "FINGERPRINT", config.fingerprint);
        setStringField(buildClassGlobal, "ID", config.id);
        
        setStringField(versionClassGlobal, "RELEASE", config.release);
        setStringField(versionClassGlobal, "INCREMENTAL", config.incremental);
        setStringField(versionClassGlobal, "SECURITY_PATCH", config.securityPatch);
    }
};

/**
 * Safe file reading helper (for companion only)
 */
static std::vector<char> readFile(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) return {};
    
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    
    if (size <= 0 || size > MAX_CONFIG_SIZE) {
        fclose(file);
        return {};
    }
    
    std::vector<char> buffer(size);
    if (fread(buffer.data(), 1, size, file) != static_cast<size_t>(size)) {
        fclose(file);
        return {};
    }
    
    fclose(file);
    return buffer;
}

/**
 * Main Module Class
 */
class SpoofXManagerModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *_api, JNIEnv *_env) override {
        this->api = _api;
        this->env = _env;
        LOGI("SpoofXManager loaded");
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        const char* niceNameCStr = env->GetStringUTFChars(args->nice_name, nullptr);
        if (!niceNameCStr) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        std::string niceName(niceNameCStr);
        env->ReleaseStringUTFChars(args->nice_name, niceNameCStr);
        
        // IMPORTANT: Never hook system_server
        if (niceName == "system_server") {
            LOGD("Skipping system_server process");
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (!extractPackageName(args)) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (!loadConfigurationFromCompanion()) {
            LOGD("No configuration for %s", packageName.c_str());
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        
        isConfigured = true;
        api->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
    }
    
    void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {
        if (!isConfigured) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        
        if (deviceConfig.spoofProps) {
            auto& spoofer = PropertySpoofer::getInstance();
            spoofer.setAntiDetection(deviceConfig.antiDetection);
            spoofer.addOverrides(deviceConfig.toPropertyMap());
            
            if (!spoofer.installHooks()) {
                LOGW("Failed to install property hooks");
            }
        }
        
        if (deviceConfig.spoofBuild && env) {
            BuildFieldManager buildMgr(env);
            buildMgr.updateFields(deviceConfig);
        }
        
        LOGI("Spoofing applied for %s", packageName.c_str());
        
        // Unload module library from memory after hooks are installed
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
    
    void preServerSpecialize(zygisk::ServerSpecializeArgs*) override {
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
    
private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    std::string packageName;
    DeviceConfig deviceConfig;
    nlohmann::json configJson;
    bool isConfigured = false;
    
    bool extractPackageName(zygisk::AppSpecializeArgs *args) {
        if (!env || !args || !args->app_data_dir) return false;
        
        const char* dir = env->GetStringUTFChars(args->app_data_dir, nullptr);
        if (!dir) return false;
        std::string dataDir(dir);
        env->ReleaseStringUTFChars(args->app_data_dir, dir);
        
        size_t pos = dataDir.rfind('/');
        if (pos == std::string::npos) return false;
        
        packageName = dataDir.substr(pos + 1);
        pos = packageName.find(':');
        if (pos != std::string::npos) {
            packageName = packageName.substr(0, pos);
        }
        return !packageName.empty();
    }
    
    bool loadConfigurationFromCompanion() {
        int fd = api->connectCompanion();
        if (fd < 0) {
            LOGE("Failed to connect to companion");
            return false;
        }
        
        size_t jsonSize = 0;
        if (xread(fd, &jsonSize, sizeof(size_t)) != sizeof(size_t) || jsonSize == 0 || jsonSize > MAX_CONFIG_SIZE) {
            close(fd);
            return false;
        }
        
        std::string jsonStr(jsonSize, '\0');
        if (xread(fd, jsonStr.data(), jsonSize) != static_cast<ssize_t>(jsonSize)) {
            close(fd);
            return false;
        }
        
        close(fd);
        return parseJSON(jsonStr);
    }
    
    bool parseJSON(const std::string& jsonStr) {
        try {
            configJson = nlohmann::json::parse(jsonStr, nullptr, false, true);
            if (configJson.is_discarded()) {
                LOGE("Invalid JSON format");
                return false;
            }
            
            std::string groupName = findGroupForPackage();
            if (groupName.empty()) {
                return false;
            }
            
            LOGD("Package %s found in group %s", packageName.c_str(), groupName.c_str());
            return loadDeviceConfigForGroup(groupName);
            
        } catch (const std::exception& e) {
            LOGE("JSON parse error: %s", e.what());
            return false;
        }
    }
    
    std::string findGroupForPackage() {
        if (!configJson.contains("groups") || !configJson["groups"].is_object()) return "";
        
        for (const auto& [groupName, groupData] : configJson["groups"].items()) {
            if (!groupData.contains("packages") || !groupData["packages"].is_array()) continue;
            
            for (const auto& pkg : groupData["packages"]) {
                if (pkg.is_string() && pkg.get<std::string>() == packageName) {
                    return groupName;
                }
            }
        }
        return "";
    }
    
    bool loadDeviceConfigForGroup(const std::string& groupName) {
        if (!configJson["groups"][groupName].contains("deviceConfig")) return false;
        
        auto& config = configJson["groups"][groupName]["deviceConfig"];
        if (!config.is_object()) return false;
        
        auto getString = [&](const char* key) { return config.value(key, ""); };
        auto getBool = [&](const char* key, bool def) { return config.value(key, def); };
        
        // Load props, using camelCase/PascalCase keys for consistency with playintegrityfix
        deviceConfig.brand = getString("BRAND");
        deviceConfig.device = getString("DEVICE");
        deviceConfig.manufacturer = getString("MANUFACTURER");
        deviceConfig.model = getString("MODEL");
        deviceConfig.fingerprint = getString("FINGERPRINT");
        deviceConfig.product = getString("PRODUCT");
        deviceConfig.securityPatch = getString("SECURITY_PATCH");
        deviceConfig.sdk = getString("SDK");
        deviceConfig.release = getString("RELEASE");
        deviceConfig.incremental = getString("INCREMENTAL");
        deviceConfig.id = getString("ID");
        
        // Feature flags
        deviceConfig.spoofProps = getBool("spoofProps", true);
        deviceConfig.spoofBuild = getBool("spoofBuild", true);
        deviceConfig.antiDetection = getBool("antiDetection", true);
        
        debugEnabled = configJson.value("debug", false);
        
        LOGD("Device configuration loaded for group %s", groupName.c_str());
        return true;
    }
};

/**
 * Companion handler
 */
static void companion(int fd) {
    if (fd < 0) return;
    
    std::vector<char> buffer;
    if (access(PRIMARY_CONFIG, F_OK) == 0) {
        buffer = readFile(PRIMARY_CONFIG);
    } else if (access(SECONDARY_CONFIG, F_OK) == 0) {
        buffer = readFile(SECONDARY_CONFIG);
    }
    
    size_t size = buffer.size();
    xwrite(fd, &size, sizeof(size_t));
    if (size > 0) {
        xwrite(fd, buffer.data(), size);
    }
    close(fd);
}

} // namespace SpoofXManager

REGISTER_ZYGISK_MODULE(SpoofXManager::SpoofXManagerModule)
REGISTER_ZYGISK_COMPANION(SpoofXManager::companion)