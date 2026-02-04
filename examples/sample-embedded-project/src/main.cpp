/**
 * Healthcare Device - Main Application
 * 
 * Medical device software for patient monitoring
 * Compliant with IEC 62304 Class B
 */

#include <stdint.h>
#include "sensor.h"
#include "display.h"

// FreeRTOS headers
extern "C" {
    #include "FreeRTOS.h"
    #include "task.h"
}

// Third-party libraries
#include "spdlog/spdlog.h"
#include "nlohmann/json.hpp"

#define FIRMWARE_VERSION "1.0.0"

int main(void) {
    // Initialize logging
    spdlog::info("Healthcare Device v{}", FIRMWARE_VERSION);
    
    // Initialize hardware
    sensor_init();
    display_init();
    
    // Start FreeRTOS scheduler
    vTaskStartScheduler();
    
    // Should never reach here
    while(1);
    
    return 0;
}
