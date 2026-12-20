/* Host-test stand-in for the few lwIP types wireguard.h names. Not used on the device. */
#ifndef WG_TEST_LWIP_ARCH_H
#define WG_TEST_LWIP_ARCH_H
#include <stdint.h>
typedef int8_t err_t;
typedef uint8_t u8_t;
typedef uint16_t u16_t;
typedef uint32_t u32_t;
#define LWIP_IPV4 1
#define LWIP_IPV6 0
#endif
