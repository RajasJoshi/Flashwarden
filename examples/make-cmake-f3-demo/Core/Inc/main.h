/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MAIN_H
#define MAIN_H
#include <stdint.h>

#define LED_REG (*(volatile uint32_t *)0x48000014u)

void led_set(int on);
uint32_t led_pattern(const uint8_t *steps, int count);

#endif
