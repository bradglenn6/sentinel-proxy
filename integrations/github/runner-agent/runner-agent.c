#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;

static void stop_agent(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static int contains_cgroup(const uint64_t *ids, size_t count, uint64_t cgroup_id)
{
    for (size_t i = 0; i < count; i++) {
        if (ids[i] == cgroup_id)
            return 1;
    }
    return 0;
}

static int load_tracked_cgroups(int tracked_fd, int counts_fd, const char *path, int require_nonempty)
{
    FILE *allowlist = fopen(path, "r");
    if (!allowlist) {
        fprintf(stderr, "cannot open cgroup allowlist: %s\n", strerror(errno));
        return -1;
    }

    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    uint64_t desired[4096];
    size_t count = 0;
    while ((length = getline(&line, &capacity, allowlist)) >= 0) {
        char *start = line;
        while (*start == ' ' || *start == '\t')
            start++;
        if (!isdigit((unsigned char)*start)) {
            fprintf(stderr, "invalid cgroup ID in allowlist\n");
            free(line);
            fclose(allowlist);
            return -1;
        }
        char *end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(start, &end, 10);
        while (end && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n'))
            end++;
        if (errno || end == start || (end && *end != '\0') || parsed == 0) {
            fprintf(stderr, "invalid cgroup ID in allowlist\n");
            free(line);
            fclose(allowlist);
            return -1;
        }
        if (count == sizeof(desired) / sizeof(desired[0])) {
            fprintf(stderr, "cgroup allowlist exceeds the 4096-entry limit\n");
            free(line);
            fclose(allowlist);
            return -1;
        }
        if (!contains_cgroup(desired, count, (uint64_t)parsed))
            desired[count++] = (uint64_t)parsed;
    }

    if (ferror(allowlist)) {
        fprintf(stderr, "cannot read cgroup allowlist\n");
        free(line);
        fclose(allowlist);
        return -1;
    }
    free(line);
    fclose(allowlist);
    if (require_nonempty && count == 0) {
        fprintf(stderr, "cgroup allowlist is empty; refusing to run without an explicit job scope\n");
        return -1;
    }

    for (size_t i = 0; i < count; i++) {
        uint8_t enabled = 1;
        if (bpf_map_update_elem(tracked_fd, &desired[i], &enabled, BPF_ANY) != 0) {
            fprintf(stderr, "cannot update tracked cgroup map: %s\n", strerror(errno));
            return -1;
        }
    }

    uint64_t existing[4096];
    size_t existing_count = 0;
    uint64_t current_id;
    uint64_t previous_id;
    int status = bpf_map_get_next_key(tracked_fd, NULL, &current_id);
    while (status == 0) {
        if (existing_count == sizeof(existing) / sizeof(existing[0])) {
            fprintf(stderr, "tracked cgroup map exceeds the 4096-entry limit\n");
            return -1;
        }
        existing[existing_count++] = current_id;
        previous_id = current_id;
        status = bpf_map_get_next_key(tracked_fd, &previous_id, &current_id);
    }
    if (status != -1 || errno != ENOENT) {
        fprintf(stderr, "cannot read tracked cgroup map: %s\n", strerror(errno));
        return -1;
    }

    for (size_t i = 0; i < existing_count; i++) {
        if (!contains_cgroup(desired, count, existing[i])) {
            if (bpf_map_delete_elem(tracked_fd, &existing[i]) != 0 && errno != ENOENT) {
                fprintf(stderr, "cannot remove expired cgroup scope: %s\n", strerror(errno));
                return -1;
            }
            if (bpf_map_delete_elem(counts_fd, &existing[i]) != 0 && errno != ENOENT) {
                fprintf(stderr, "cannot remove expired cgroup counters: %s\n", strerror(errno));
                return -1;
            }
        }
    }
    return count;
}

static int report_counts(int tracked_fd, int counts_fd)
{
    uint64_t cgroup_id;
    uint64_t previous_id;
    uint64_t count;
    errno = 0;
    int key_exists = bpf_map_get_next_key(counts_fd, NULL, &cgroup_id);
    while (key_exists == 0) {
        if (bpf_map_lookup_elem(counts_fd, &cgroup_id, &count) == 0 &&
            bpf_map_lookup_elem(tracked_fd, &cgroup_id, &(uint8_t){1}) == 0) {
            printf("{\"component\":\"zerolabz-runner-agent\",\"event\":\"process_exec_count\","
                   "\"cgroup_id\":%llu,\"count\":%llu}\n",
                   (unsigned long long)cgroup_id, (unsigned long long)count);
        }
        previous_id = cgroup_id;
        errno = 0;
        key_exists = bpf_map_get_next_key(counts_fd, &previous_id, &cgroup_id);
    }
    if (key_exists != -1 || errno != ENOENT) {
        fprintf(stderr, "cannot read process execution counters: %s\n", strerror(errno));
        return -1;
    }
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <runner.bpf.o> <tracked-cgroups-file>\n", argv[0]);
        return 2;
    }

    struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
    long error = libbpf_get_error(object);
    if (error) {
        fprintf(stderr, "cannot open eBPF object: %s\n", strerror((int)-error));
        return 1;
    }
    if (bpf_object__load(object) != 0) {
        fprintf(stderr, "cannot load eBPF object: %s\n", strerror(errno));
        bpf_object__close(object);
        return 1;
    }

    struct bpf_program *program = bpf_object__find_program_by_name(object, "count_runner_process_exec");
    struct bpf_map *tracked = bpf_object__find_map_by_name(object, "tracked_cgroups");
    struct bpf_map *counts = bpf_object__find_map_by_name(object, "exec_counts");
    if (!program || !tracked || !counts) {
        fprintf(stderr, "eBPF object is missing the expected program or maps\n");
        bpf_object__close(object);
        return 1;
    }

    int tracked_fd = bpf_map__fd(tracked);
    int counts_fd = bpf_map__fd(counts);
    int cgroups_loaded = load_tracked_cgroups(tracked_fd, counts_fd, argv[2], 1);
    if (cgroups_loaded < 0) {
        bpf_object__close(object);
        return 1;
    }

    struct bpf_link *link = bpf_program__attach(program);
    error = libbpf_get_error(link);
    if (error) {
        fprintf(stderr, "cannot attach eBPF tracepoint: %s\n", strerror((int)-error));
        bpf_object__close(object);
        return 1;
    }

    signal(SIGINT, stop_agent);
    signal(SIGTERM, stop_agent);
    printf("{\"component\":\"zerolabz-runner-agent\",\"event\":\"started\","
           "\"tracked_cgroups\":%d,\"scope\":\"configured-cgroups-only\"}\n", cgroups_loaded);
    fflush(stdout);
    unsigned int seconds_since_refresh = 0;
    unsigned int seconds_since_report = 0;
    while (!stopping) {
        sleep(1);
        seconds_since_refresh++;
        seconds_since_report++;
        if (seconds_since_refresh >= 5) {
            int current_count = load_tracked_cgroups(tracked_fd, counts_fd, argv[2], 0);
            if (current_count < 0) {
                fprintf(stderr, "cgroup allowlist refresh failed; stopping observer\n");
                bpf_link__destroy(link);
                bpf_object__close(object);
                return 1;
            }
            seconds_since_refresh = 0;
        }
        if (seconds_since_report >= 60) {
            if (report_counts(tracked_fd, counts_fd) != 0) {
                bpf_link__destroy(link);
                bpf_object__close(object);
                return 1;
            }
            seconds_since_report = 0;
        }
    }

    bpf_link__destroy(link);
    bpf_object__close(object);
    return 0;
}
