/* powersensectl — CLI-клиент к android.hardware.powersense HAL
 * Использование:
 *   powersensectl get | info
 *   powersensectl set '{"enabled":true,"cap2":1700000,"soc":"80:90,40:55"}'
 */
#include <android/binder_manager.h>
#include <aidl/android/hardware/powersense/IPowerSense.h>
#include <android-base/logging.h>

#include <cstdio>
#include <string>

using namespace aidl::android::hardware::powersense;

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s get|info|set '<json>'\n", argv[0]);
        return 2;
    }
    std::shared_ptr<IPowerSense> svc = IPowerSense::fromBinder(ndk::SpAIBinder(
        AServiceManager_waitForService("android.hardware.powersense.IPowerSense/default")));
    if (!svc) {
        fprintf(stderr, "service not found\n");
        return 1;
    }
    std::string arg = argv[1];
    if (arg == "get") {
        std::string out;
        auto st = svc->getConfig(&out);
        if (st.isOk()) { printf("%s\n", out.c_str()); return 0; }
        fprintf(stderr, "getConfig failed\n"); return 1;
    }
    if (arg == "info") {
        std::string out;
        auto st = svc->getInfo(&out);
        if (st.isOk()) { printf("%s\n", out.c_str()); return 0; }
        fprintf(stderr, "getInfo failed\n"); return 1;
    }
    if (arg == "set" && argc == 3) {
        auto st = svc->setConfig(argv[2]);
        if (st.isOk()) { printf("ok\n"); return 0; }
        fprintf(stderr, "setConfig failed\n"); return 1;
    }
    fprintf(stderr, "bad args\n");
    return 2;
}
