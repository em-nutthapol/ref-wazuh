/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * A SIGTERM delivered to a thread that holds the child process list lock must not stop wazuh-modulesd from exiting.
 * It runs in a child process with the real exit(), its atexit cleanup and the real signal delivery, in a binary of
 * its own so that exit() and sleep() are not wrapped.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <errno.h>
#include <signal.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/wait.h>

#define main wm_main
#include "../../../wazuh_modules/main.c"
#undef main

#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"

#define CHILD_TIMEOUT_MS 10000

/* OSList_AddData() runs inside wm_append_sid() with the child process list lock held. The wrapper parks the calling
   thread there until the test releases it, so a signal can be delivered while the lock is held. */

static pthread_mutex_t park_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t park_cond = PTHREAD_COND_INITIALIZER;
static bool parked = false;
static bool released = false;

void * __real_OSList_AddData(OSList * list, void * data);

void * __wrap_OSList_AddData(OSList * list, void * data) {
    pthread_mutex_lock(&park_mutex);
    parked = true;
    pthread_cond_broadcast(&park_cond);
    while (!released) {
        pthread_cond_wait(&park_cond, &park_mutex);
    }
    pthread_mutex_unlock(&park_mutex);

    return __real_OSList_AddData(list, data);
}

static void * append_sid_thread(__attribute__((unused)) void * arg) {
    wm_append_sid(12345);
    return NULL;
}

static void child_main(void) {
    pthread_t thread;
    static char msg[64];

    snprintf(msg, sizeof(msg), "Signal received: %d, handling.", SIGTERM);
    expect_string(__wrap__mdebug2, formatted_msg, msg);
    expect_string(__wrap__minfo, formatted_msg, "Shutting down Wazuh modules.");

    // The same steps that wm_setup() and main() take
    wm_children_pool_init();
    atexit(wm_cleanup);
    wm_signals_configure();

    if (pthread_create(&thread, NULL, append_sid_thread, NULL) != 0) {
        _exit(10);
    }

    pthread_mutex_lock(&park_mutex);
    while (!parked) {
        pthread_cond_wait(&park_cond, &park_mutex);
    }
    pthread_mutex_unlock(&park_mutex);

    // The thread holds the child process list lock: deliver the service manager's SIGTERM to it
    if (pthread_kill(thread, SIGTERM) != 0) {
        _exit(11);
    }

    const int signum = wm_wait_shutdown_signal();

    // The interrupted thread resumes and releases the lock
    pthread_mutex_lock(&park_mutex);
    released = true;
    pthread_cond_broadcast(&park_cond);
    pthread_mutex_unlock(&park_mutex);
    pthread_join(thread, NULL);

    // Drop the fake sid so that the cleanup never signals a real process group
    wm_remove_sid(12345);

    // Shut down as the main thread does: the real exit() runs wm_cleanup(), which takes the same lock
    wm_shutdown(signum);
    _exit(12);
}

static void test_sigterm_on_thread_holding_children_lock(__attribute__((unused)) void ** state) {
    fflush(NULL);
    const pid_t pid = fork();
    assert_int_not_equal(pid, -1);

    if (pid == 0) {
        child_main();
    }

    int status = 0;
    pid_t rc = 0;

    for (int waited = 0; waited < CHILD_TIMEOUT_MS; waited += 10) {
        rc = waitpid(pid, &status, WNOHANG);
        if (rc != 0) {
            break;
        }
        usleep(10000);
    }

    if (rc == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        fail_msg("wazuh-modulesd did not exit within %d ms after SIGTERM", CHILD_TIMEOUT_MS);
    }

    assert_int_equal(rc, pid);
    assert_true(WIFEXITED(status));
    assert_int_equal(WEXITSTATUS(status), EXIT_SUCCESS);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sigterm_on_thread_holding_children_lock),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
