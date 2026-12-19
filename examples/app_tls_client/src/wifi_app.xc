// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.

/* Connect to the network in wifi_credentials.h, and reconnect when the
 * connection is lost. */

#include <xs1.h>
#include "wifi.h"
#include "wifi_credentials.h"

#define DEBUG_UNIT APP
#include "debug_print.h"

#define RETRY_TICKS (5 * XS1_TIMER_HZ)

static int connect(client wifi_ctrl_if i_wifi)
{
  const char ssid[] = WIFI_SSID;
  const char key[] = WIFI_PASSWORD;
  debug_printf("WiFi: connecting to \"%s\"\n", ssid);
  return i_wifi.connect(ssid, sizeof(ssid) - 1, key, sizeof(key) - 1,
                        WIFI_SECURITY_AUTO) == WIFI_SUCCESS;
}

void wifi_app(client wifi_ctrl_if i_wifi)
{
  timer tmr;
  unsigned retry_time;
  int retry = 0;

  while (1) {
    select {
      case i_wifi.event_ready():
        switch (i_wifi.get_event()) {
          case WIFI_EVENT_READY:
            if (!connect(i_wifi)) {
              retry = 1;
              tmr :> retry_time;
              retry_time += RETRY_TICKS;
            }
            break;
          case WIFI_EVENT_CONNECTED:
            debug_printf("WiFi: connected\n");
            break;
          case WIFI_EVENT_CONNECT_FAILED:
          case WIFI_EVENT_DISCONNECTED:
            debug_printf("WiFi: not connected, retrying in 5 s\n");
            retry = 1;
            tmr :> retry_time;
            retry_time += RETRY_TICKS;
            break;
          default:
            break;
        }
        break;

      case retry => tmr when timerafter(retry_time) :> void:
        retry = 0;
        if (!connect(i_wifi)) {
          retry = 1;
          retry_time += RETRY_TICKS;
        }
        break;
    }
  }
}
