/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2024 Ringbuf Authors */
#include "ringbuf.h"

void ringbuf_init(ringbuf_t *rb, uint8_t *storage, size_t size)
{
    rb->data = storage;
    rb->size = size;
    rb->head = 0;
    rb->tail = 0;
}

int ringbuf_put(ringbuf_t *rb, uint8_t value)
{
    size_t next = (rb->head + 1u) % rb->size;
    if (next == rb->tail) {
        return -1;
    }
    rb->data[rb->head] = value;
    rb->head = next;
    return 0;
}

int ringbuf_get(ringbuf_t *rb, uint8_t *value)
{
    if (rb->head == rb->tail) {
        return -1;
    }
    *value = rb->data[rb->tail];
    rb->tail = (rb->tail + 1u) % rb->size;
    return 0;
}
