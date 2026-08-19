set(srcs
    "poom_flock_core_ble.c"
    "poom_flock_core_wifi.c"
    "poom_flock_core_defaults.c"
    "poom_flock_core_sig.c")
idf_component_register(
    SRCS "${srcs}"
    INCLUDE_DIRS "include")
