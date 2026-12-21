/* SPDX-License-Identifier: Apache-2.0 */
#include "main.h"

void led_set(int on)
{
    LED_REG = on ? 1u : 0u;
}

uint32_t led_pattern(const uint8_t *steps, int count)
{
    uint32_t pattern = 0;
    int i;
    for (i = 0; i < count; i++) {
        pattern = (pattern << 1) | (steps[i] & 1u);
    }
    return pattern;
}
