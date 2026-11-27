/*
 * powersensed — EvolutionX PowerSense policy daemon
 *
 * Combines per-cluster frequency cap sources and applies the minimum
 * to /sys/kernel/powersense/cap_domain{0,1,2}_khz (patched exynos-acme).
 *
 * Sources (all optional, 0/unset = unconstrained):
 *   - manual per-domain caps            persist.sys.powersense.cap.d0/1/2  (kHz)
 *   - battery SoC curve                 persist.sys.powersense.soc.points   ("soc:pct,...")
 *   - thermal curve (discharging)       persist.sys.powersense.therm.points ("temp_milli:pct,...")
 *   - thermal curve (charging)          persist.sys.powersense.chrg.points
 *
 * Camera / fingerprint exceptions are handled in-kernel via bypass flags
 * written by the power HAL from powerhint.json boost actions.
 */

#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <aidl/android/hardware/powersense/BnPowerSense.h>

#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/strings.h>

#include <cstdio>
#include <dirent.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include <algorithm>

using android::base::GetProperty;
using android::base::SetProperty;
using android::base::Tokenize;
using android::base::Trim;

static constexpr const char* kPsDir = "/sys/kernel/powersense";
static constexpr const char* kPropPrefix = "persist.vendor.ps.";
static constexpr int kRepCpu[3] = {0, 4, 8};   // little, mid, big (zuma)

struct CurvePoint {
    int x;      // SoC %  or  temp milli-degrees
    int pct;    // percent of stock max
};

static int g_stock_max[3];
static std::vector<int> g_freq_table[3];
static std::vector<int> g_whitelist_uids;
static std::chrono::steady_clock::time_point g_app_boost_until;

static int read_file_int(const char* path, int def) {
    FILE* f = fopen(path, "r");
    if (!f) return def;
    int v = def;
    if (fscanf(f, "%d", &v) != 1) v = def;
    fclose(f);
    return v;
}

static void write_file(const char* path, const char* value) {
    FILE* f = fopen(path, "w");
    if (!f) return;
    fputs(value, f);
    fclose(f);
}

static void read_freq_tables() {
    char path[128];
    for (int d = 0; d < 3; d++) {
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_available_frequencies",
                 kRepCpu[d]);
        FILE* f = fopen(path, "r");
        if (!f) continue;
        g_freq_table[d].clear();
        int v;
        while (fscanf(f, "%d", &v) == 1) g_freq_table[d].push_back(v);
        fclose(f);
        std::sort(g_freq_table[d].begin(), g_freq_table[d].end());
    }
}

/* Foreground-детект: cpuset top-app (ActivityManager сам держит там
 * foreground-процесс). Читаем tasks -> pid -> uid, сравниваем с whitelist. */
static const char* kTopAppPaths[] = {
    "/dev/cpuctl/top-app/tasks",
    "/dev/cpuctl/foreground/tasks",
    "/dev/cpuset/top-app/tasks",
    "/dev/cpuset/foreground/tasks",
    "/dev/stune/top-app/tasks",
    nullptr,
};
static std::string g_topapp_path;

/* Основной метод: /dev/cpuctl/foreground/uid_<N>/ — ActivityManager создаёт
 * per-uid cgroup для активных приложений и убирает при уходе в фон. */
static bool check_uid_cgroup_dir(const char* base) {
    DIR* d = opendir(base);
    if (!d) return false;
    struct dirent* e;
    bool hit = false;
    while (!hit && (e = readdir(d)) != nullptr) {
        if (strncmp(e->d_name, "uid_", 4) != 0) continue;
        int uid = atoi(e->d_name + 4);
        if (uid > 0 && std::find(g_whitelist_uids.begin(), g_whitelist_uids.end(),
                                 uid) != g_whitelist_uids.end())
            hit = true;
    }
    closedir(d);
    return hit;
}

static bool check_foreground_whitelisted() {
    if (g_whitelist_uids.empty()) return false;
    static int dbg_tick = 0;
    if ((dbg_tick++ % 15) == 0) {  // раз в ~30 сек
        std::string wl;
        for (int u : g_whitelist_uids) { if (!wl.empty()) wl += ","; wl += std::to_string(u); }
        LOG(INFO) << "powersense detect: wl=[" << wl << "]";
        for (int i = 0; kTopAppPaths[i]; i++) {
            FILE* f = fopen(kTopAppPaths[i], "r");
            if (!f) { LOG(INFO) << "powersense detect: " << kTopAppPaths[i] << " ENOENT"; continue; }
            int n = 0;
            char line[64];
            while (fgets(line, sizeof(line), f)) n++;
            fclose(f);
            LOG(INFO) << "powersense detect: " << kTopAppPaths[i] << " pids=" << n;
        }
    }
    /* 1) top-app cgroup (самый точный, если есть) */
    if (check_uid_cgroup_dir("/dev/cpuctl/top-app")) return true;
    /* 2) foreground cgroup: активные приложения процесса */
    if (check_uid_cgroup_dir("/dev/cpuctl/foreground")) return true;
    /* 3) cgroup v2 /sys/fs/cgroup/apps/uid_<N>/ — per-uid каталоги активных
     * приложений (ActivityManager). Никакого /proc: никогда не нарушим
     * neverallow на sys_ptrace. */
    DIR* d = opendir("/sys/fs/cgroup/apps");
    LOG(INFO) << "powersense detect: cg2 opendir=" << (d ? "ok" : "NULL");
    if (d) {
        struct dirent* e;
        bool hit = false;
        int uids_seen = 0, wl_seen = 0;
        while ((e = readdir(d)) != nullptr) {
            if (strncmp(e->d_name, "uid_", 4) != 0) continue;
            uids_seen++;
            int uid = atoi(e->d_name + 4);
            if (uid > 0 && std::find(g_whitelist_uids.begin(), g_whitelist_uids.end(),
                                     uid) != g_whitelist_uids.end()) {
                wl_seen++; LOG(INFO) << "powersense detect: cg2 MATCH uid_" << uid;
                hit = true;
            }
        }
        closedir(d);
        LOG(INFO) << "powersense detect: cg2 uids=" << uids_seen << " wl_matches=" << wl_seen;
        if (hit) return true;
    }
    return false;
}

static bool read_stock_max() {
    char path[128];
    for (int d = 0; d < 3; d++) {
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", kRepCpu[d]);
        g_stock_max[d] = read_file_int(path, 0);
        if (g_stock_max[d] <= 0) return false;
    }
    return true;
}

/* Парсит "x1:p1,x2:p2,..." в отсортированный по x вектор */
static std::vector<CurvePoint> parse_curve(const std::string& spec) {
    std::vector<CurvePoint> out;
    for (auto& tok : Tokenize(spec, ",")) {
        auto kv = Tokenize(tok, ":");
        if (kv.size() != 2) continue;
        CurvePoint p{atoi(Trim(kv[0]).c_str()), atoi(Trim(kv[1]).c_str())};
        if (p.pct < 0) p.pct = 0;
        if (p.pct > 100) p.pct = 100;
        out.push_back(p);
    }
    std::sort(out.begin(), out.end(),
              [](const CurvePoint& a, const CurvePoint& b) { return a.x < b.x; });
    return out;
}

/* Линейная интерполяция процента по x; за границами — ближайшая точка */
static int curve_pct(const std::vector<CurvePoint>& c, int x) {
    if (c.empty()) return -1;  // кривая не задана
    if (x <= c.front().x) return c.front().pct;
    if (x >= c.back().x) return c.back().pct;
    for (size_t i = 1; i < c.size(); i++) {
        if (x <= c[i].x) {
            const CurvePoint& a = c[i - 1];
            const CurvePoint& b = c[i];
            if (b.x == a.x) return b.pct;
            int t = (x - a.x) * 100 / (b.x - a.x);
            return a.pct + (b.pct - a.pct) * t / 100;
        }
    }
    return c.back().pct;
}

static int read_soc() {
    return read_file_int("/sys/class/power_supply/battery/capacity", -1);
}

static bool read_charging() {
    FILE* f = fopen("/sys/class/power_supply/battery/status", "r");
    if (!f) return false;
    char buf[64] = {0};
    fgets(buf, sizeof(buf), f);
    fclose(f);
    std::string s = Trim(buf);
    return s == "Charging" || s == "Full" || s == "Fast";
}

/* Температура: зона по типу из проперти, дефолт — первая содержащая "VIRTUAL-SKIN" */
static int read_thermal(const std::string& want_type) {
    static int cached_zone = -1;
    char path[160];

    if (cached_zone < 0) {
        for (int z = 0; z < 96; z++) {
            snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/type", z);
            FILE* f = fopen(path, "r");
            if (!f) break;
            char t[96] = {0};
            fgets(t, sizeof(t), f);
            fclose(f);
            std::string ts = Trim(t);
            if (!want_type.empty() && ts == want_type) { cached_zone = z; break; }
            if (want_type.empty() && ts.find("VIRTUAL-SKIN") != std::string::npos) {
                cached_zone = z; break;
            }
        }
        if (cached_zone < 0) cached_zone = 0;
    }
    snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/temp", cached_zone);
    return read_file_int(path, -1);
}


/* ---------- минимальный плоский JSON ---------- */
static std::string jget(const std::string& j, const std::string& key) {
    std::string pat = "\"" + key + "\":";
    size_t p = j.find(pat);
    if (p == std::string::npos) return "";
    p += pat.size();
    if (j[p] == '"') { size_t e = j.find('"', p + 1); return j.substr(p + 1, e - p - 1); }
    size_t e = j.find_first_of(",}", p);
    return Trim(j.substr(p, e - p));
}
static std::string jstr(const std::string& s) { return "\"" + s + "\""; }

using namespace aidl::android::hardware::powersense;

struct PsService : public BnPowerSense {
    ndk::ScopedAStatus getConfig(std::string* out) override {
        std::string e = GetProperty(std::string(kPropPrefix) + "enabled", "0");
        std::string j = std::string("{\"enabled\":") + (e == "1" ? "true" : "false");
        for (int d = 0; d < 3; d++)
            j += ",\"cap" + std::to_string(d) + "\":" +
                 GetProperty(std::string(kPropPrefix) + "cap" + std::to_string(d), "0");
        j += ",\"soc\":" + jstr(GetProperty(std::string(kPropPrefix) + "soc", ""));
        j += ",\"therm\":" + jstr(GetProperty(std::string(kPropPrefix) + "therm", ""));
        j += ",\"chrg\":" + jstr(GetProperty(std::string(kPropPrefix) + "chrg", ""));
        j += ",\"zone\":" + jstr(GetProperty(std::string(kPropPrefix) + "zone", ""));
        j += ",\"apps\":" + jstr(GetProperty(std::string(kPropPrefix) + "apps", ""));
        *out = j + "}";
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setConfig(const std::string& in_json) override {
        SetProperty(std::string(kPropPrefix) + "enabled", jget(in_json, "enabled") == "true" ? "1" : "0");
        for (int d = 0; d < 3; d++) {
            std::string v = jget(in_json, "cap" + std::to_string(d));
            if (!v.empty()) SetProperty(std::string(kPropPrefix) + "cap" + std::to_string(d), v);
        }
        for (const char* k : {"soc", "therm", "chrg", "zone", "apps"})
            SetProperty(std::string(kPropPrefix) + k, jget(in_json, k));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getInfo(std::string* out) override {
        std::string j = "{\"stock\":[" + std::to_string(g_stock_max[0]) + "," +
               std::to_string(g_stock_max[1]) + "," + std::to_string(g_stock_max[2]) + "]";
        j += ",\"freqs\":[";
        for (int d = 0; d < 3; d++) {
            j += (d ? ",[" : "[");
            for (size_t i = 0; i < g_freq_table[d].size(); i++)
                j += (i ? "," : "") + std::to_string(g_freq_table[d][i]);
            j += "]";
        }
        j += "]}";
        *out = j;
        return ndk::ScopedAStatus::ok();
    }
};

int main() {
    LOG(INFO) << "powersensed: starting";

    if (access(kPsDir, F_OK) != 0) {
        LOG(ERROR) << "powersensed: " << kPsDir << " missing — patched kernel required";
        return 1;
    }
    while (!read_stock_max()) {
        LOG(WARNING) << "powersensed: cpufreq not ready, retry";
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    /* Не трогаем частоты до полной загрузки: расшифровка userdata и запуск
     * ядра системы должны идти на штатных частотах, иначе watchdog уронит
     * system_server (boot crash на минимальных частотах при низком заряде). */
    while (GetProperty("sys.boot_completed", "0") != "1") {
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    static std::chrono::steady_clock::time_point boot_grace_until =
        std::chrono::steady_clock::now() + std::chrono::seconds(120);
    LOG(INFO) << "powersensed: boot completed, grace 120s (floor 60% stock)";
    ABinderProcess_startThreadPool();
    auto svc = ndk::SharedRefBase::make<PsService>();
    binder_status_t st = AServiceManager_addService(
        svc->asBinder().get(), "android.hardware.powersense.IPowerSense/default");
    LOG(INFO) << "powersense: HAL service addService status=" << static_cast<int>(st)
              << " (0=ok)";
    if (st != STATUS_OK) {
        // retry: иногда первый add падает из-за гонки с SM старта vendor-этапа
        std::this_thread::sleep_for(std::chrono::seconds(1));
        st = AServiceManager_addService(
            svc->asBinder().get(), "android.hardware.powersense.IPowerSense/default");
        LOG(INFO) << "powersense: HAL service retry status=" << static_cast<int>(st);
    }

        read_freq_tables();
        LOG(INFO) << "powersensed: stock max little/mid/big = "
              << g_stock_max[0] << "/" << g_stock_max[1] << "/" << g_stock_max[2];

    int last_written[3] = {-1, -1, -1};

    while (true) {
        bool enabled = GetProperty(std::string(kPropPrefix) + std::string("enabled"), "0") == "1";

        int cap_khz[3] = {0, 0, 0};

        if (enabled) {
            // 0) исключения: приложения с максимальной производительностью
            bool app_boost = false;
            {
                std::string apps = GetProperty(std::string(kPropPrefix) + "apps", "");
                g_whitelist_uids.clear();
                for (auto& tok : Tokenize(apps, ",")) {
                    int uid = atoi(Trim(tok).c_str());
                    if (uid > 0) g_whitelist_uids.push_back(uid);
                }
                if (!g_whitelist_uids.empty() && check_foreground_whitelisted())
                    g_app_boost_until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                app_boost = std::chrono::steady_clock::now() < g_app_boost_until;
            }
            if (app_boost) {
                for (int d = 0; d < 3; d++) cap_khz[d] = 0;
            }

            /* Grace-период после загрузки: частоты не ниже 60% стока */
            if (std::chrono::steady_clock::now() < boot_grace_until) {
                for (int d = 0; d < 3; d++) {
                    int floor = (int)((long long)g_stock_max[d] * 60 / 100);
                    if (cap_khz[d] != 0 && cap_khz[d] < floor) cap_khz[d] = floor;
                    else if (cap_khz[d] == 0) cap_khz[d] = floor;
                }
            }

            // 1) ручные капы (не перебивают app-boost: исключённое приложение
            // должно работать на стоке даже при заданном капе)
            if (!app_boost) {
                for (int d = 0; d < 3; d++) {
                    int v = atoi(GetProperty(std::string(kPropPrefix) + std::string("cap") +
                                             std::to_string(d), "0").c_str());
                    if (v > 0) cap_khz[d] = v;
                }
            }
            // 2) SoC-кривая (в процентах от стока)
            auto soc_curve = parse_curve(GetProperty(std::string(kPropPrefix) + std::string("soc"), ""));
            if (!soc_curve.empty()) {
                int soc = read_soc();
                if (soc >= 0) {
                    int pct = curve_pct(soc_curve, soc);
                    if (pct >= 0)
                        for (int d = 0; d < 3; d++) {
                            int v = (int)((long long)g_stock_max[d] * pct / 100);
                            if (!app_boost && (cap_khz[d] == 0 || v < cap_khz[d])) cap_khz[d] = v;
                        }
                }
            }
            // 3) термо-кривая: обычная или зарядная
            const char* curve_prop = read_charging() ? "chrg" : "therm";
            auto th_curve = parse_curve(GetProperty(std::string(kPropPrefix) + std::string(curve_prop), ""));
            if (!th_curve.empty()) {
                std::string zt = GetProperty(std::string(kPropPrefix) + std::string("zone"), "");
                int temp = read_thermal(zt);
                if (temp > 0) {
                    int pct = curve_pct(th_curve, temp);
                    if (pct >= 0)
                        for (int d = 0; d < 3; d++) {
                            int v = (int)((long long)g_stock_max[d] * pct / 100);
                            if (!app_boost && (cap_khz[d] == 0 || v < cap_khz[d])) cap_khz[d] = v;
                        }
                }
            }
        }

        for (int d = 0; d < 3; d++) {
            if (cap_khz[d] != last_written[d]) {
                char path[96], val[24];
                snprintf(path, sizeof(path), "%s/cap_domain%d_khz", kPsDir, d);
                snprintf(val, sizeof(val), "%d", cap_khz[d]);
                write_file(path, val);
                last_written[d] = cap_khz[d];
                LOG(INFO) << "powersense: domain" << d << " cap -> " << (cap_khz[d] ?: 0);
            }
        }
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
}
