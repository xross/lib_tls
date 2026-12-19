// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.

/*
 * TLS client example for the XK-EVK-XU316.
 *
 * Tile 0: WiFi driver (lib_wifi) and TLS client (lib_tls).
 * Tile 1: TCP/IP stack (lib_xtcp), WiFi connection and the HTTPS tests.
 */

#include <xs1.h>
#include <platform.h>
#include <string.h>
#include <quadflash.h>

#include "wifi.h"
#include "xtcp.h"
#include "tls.h"
#include "ca_certs.h"
#if defined(TLS_TEST_HOST)
#include "test_ca.h"
#else
#define TEST_CA_PEM ""
#endif

void wifi_app(client wifi_ctrl_if i_wifi);
void https_test(client tls_if i_tls);

// Root certificates trusted by the TLS client
static const char ca_bundle[] = CA_CERTS_PEM TEST_CA_PEM;

wifi_wf200_ports_t wifi_ports = {
  WIFI_CLK, WIFI_MOSI, WIFI_MISO, WIFI_CS_N, WIFI_WUP_RST_N, WIFI_WIRQ,
  on tile[0]: XS1_CLKBLK_1,
  1,  // Chip select is bit 1 of port 4F
  0,  // Wake-up is bit 0 of port 4E
  1   // Reset is bit 1 of port 4E
};

fl_QSPIPorts flash_ports = {
  PORT_SQI_CS, PORT_SQI_SCLK, PORT_SQI_SIO, on tile[0]: XS1_CLKBLK_2
};

static xtcp_ipconfig_t ipconfig = {{0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};  // DHCP

void xtcp_configure_mac(unsigned netif_id, uint8_t mac_address[MACADDR_NUM_BYTES]) {
  const uint8_t mac[MACADDR_NUM_BYTES] = {0x02, 0x00, 0x00, 0x31, 0x60, 0x01};
  (void)netif_id;
  memcpy(mac_address, mac, MACADDR_NUM_BYTES);
}

int main(void)
{
  ethernet_cfg_if i_cfg[1];
  ethernet_rx_if i_rx;
  ethernet_tx_if i_tx[1];
  wifi_ctrl_if i_wifi[1];
  xtcp_if i_xtcp[1];
  tls_if i_tls[1];

  par {
    on tile[0]: wifi_wf200(i_cfg, 1, i_rx, i_tx, 1, i_wifi, 1, wifi_ports, flash_ports);
    on tile[0]: tls_client(i_tls, 1, i_xtcp[0], ca_bundle, sizeof(ca_bundle));

    on tile[1]: xtcp_lwip(i_xtcp, 1, null, i_cfg[0], i_rx, i_tx[0], ipconfig);
    on tile[1]: wifi_app(i_wifi[0]);
    on tile[1]: https_test(i_tls[0]);
  }
  return 0;
}
