#include "sniffer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static double_buffer_t g_db;
static int g_batch_count = 0;

void init_double_buffer(void) {
    memset(&g_db, 0, sizeof(g_db));
    pthread_mutex_init(&g_db.mutex, NULL);
    pthread_cond_init(&g_db.cond, NULL);
    g_db.active_idx = 0;
    g_db.buffers[0].batch_start = time(NULL);
    g_db.buffers[1].batch_start = time(NULL);
    g_db.ready_to_process = 0;
}

void destroy_double_buffer(void) {
    pthread_mutex_destroy(&g_db.mutex);
    pthread_cond_destroy(&g_db.cond);
}

/*
 * Pushes a parsed packet into the active double buffer.
 * Performs quick swapping if the active buffer gets completely full.
 */
void push_packet_to_batch(const parsed_packet_t* pkt) {
    pthread_mutex_lock(&g_db.mutex);

    packet_batch_t* active = &g_db.buffers[g_db.active_idx];
    
    /* Add packet to active buffer */
    if (active->count < 256) {
        memcpy(&active->packets[active->count], pkt, sizeof(parsed_packet_t));
        active->count++;
    }

    /* Swap buffer instantly if it reaches absolute capacity limit */
    if (active->count >= 256) {
        int next_idx = 1 - g_db.active_idx;
        packet_batch_t* next = &g_db.buffers[next_idx];
        
        /* Ensure the other buffer has been processed and is ready */
        if (next->count == 0 && !g_db.ready_to_process) {
            g_db.active_idx = next_idx;
            next->batch_start = time(NULL);
            g_db.ready_to_process = 1;
            pthread_cond_signal(&g_db.cond);
        } else {
            /* Drop packet if processor is backing up */
            log_warn("AI processor thread backup. Frame dropped.");
        }
    }

    pthread_mutex_unlock(&g_db.mutex);
}

/*
 * Background thread tasked with monitoring the interval timer, 
 * swapping buffers, and launching the batched AI inference tasks.
 */
void* batch_processor_thread_func(void* arg) {
    log_info("AI batch processor thread started.");

    while (!g_shutdown) {
        /* Sleep for batch interval */
        for (int i = 0; i < g_batch_interval && !g_shutdown; i++) {
            sleep(1);
        }

        if (g_shutdown) break;

        /* Lock and swap buffers */
        pthread_mutex_lock(&g_db.mutex);

        packet_batch_t* current = &g_db.buffers[g_db.active_idx];
        
        if (current->count > 0) {
            /* Swap buffers */
            int processed_idx = g_db.active_idx;
            g_db.active_idx = 1 - g_db.active_idx;
            
            /* Initialize new active buffer */
            g_db.buffers[g_db.active_idx].count = 0;
            g_db.buffers[g_db.active_idx].batch_start = time(NULL);
            
            g_db.ready_to_process = 1;
            
            pthread_mutex_unlock(&g_db.mutex);

            /* Process batch */
            packet_batch_t* batch_to_process = &g_db.buffers[processed_idx];
            g_batch_count++;

            print_batch_header(g_batch_count, batch_to_process->count, 
                               batch_to_process->batch_start, time(NULL));

            /* Run AI Analysis on the copy, leaving the new active buffer unblocked */
            analyze_batch_with_ai(batch_to_process);

            /* Clear processed buffer */
            pthread_mutex_lock(&g_db.mutex);
            batch_to_process->count = 0;
            g_db.ready_to_process = 0;
            pthread_mutex_unlock(&g_db.mutex);
        } else {
            pthread_mutex_unlock(&g_db.mutex);
        }
    }

    log_info("AI batch processor thread shutdown complete.");
    pthread_exit(NULL);
}
