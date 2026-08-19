set(srcs "poom_flock_detector.c")
idf_component_register(
    SRCS "${srcs}"
    INCLUDE_DIRS "include"
    REQUIRES bt esp_wifi poom_ble_gatt_client poom_flock_core poom_wifi_ctrl sd_card)
