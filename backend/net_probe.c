#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_host_metrics(void) {
    double load1 = 0.0;
    FILE *f_load = fopen("/proc/loadavg", "r");
    if (f_load) {
        if (fscanf(f_load, "%lf", &load1) != 1) load1 = 0.0;
        fclose(f_load);
    }

    long mem_total_kb = 0, mem_avail_kb = 0;
    FILE *f_mem = fopen("/proc/meminfo", "r");
    if (f_mem) {
        char key[64];
        long val = 0;
        char unit[16];
        while (fscanf(f_mem, "%63s %ld %15s", key, &val, unit) >= 2) {
            if (strcmp(key, "MemTotal:") == 0) mem_total_kb = val;
            else if (strcmp(key, "MemAvailable:") == 0) mem_avail_kb = val;
            if (mem_total_kb > 0 && mem_avail_kb > 0) break;
        }
        fclose(f_mem);
    }

    double total_gb = (double)mem_total_kb / (1024.0 * 1024.0);
    double used_gb = (double)(mem_total_kb - mem_avail_kb) / (1024.0 * 1024.0);
    double mem_pct = mem_total_kb > 0 ? (used_gb / total_gb) * 100.0 : 0.0;

    printf("{\"engine\":\"c-native\",\"load1\":%.2f,\"memory_percent\":%.1f,\"memory_used_gb\":%.2f,\"memory_total_gb\":%.2f}\n",
           load1, mem_pct, used_gb, total_gb);
}

static void print_payload_entropy(void) {
    unsigned long counts[256] = {0};
    unsigned long total = 0;
    unsigned long non_ascii = 0;
    unsigned char buf[4096];
    size_t n;

    while ((n = fread(buf, 1, sizeof(buf), stdin)) > 0) {
        for (size_t i = 0; i < n; i++) {
            counts[buf[i]]++;
            if (buf[i] > 126 || (buf[i] < 32 && buf[i] != '\n' && buf[i] != '\r' && buf[i] != '\t')) {
                non_ascii++;
            }
        }
        total += (unsigned long)n;
    }

    double entropy = 0.0;
    if (total > 0) {
        for (int i = 0; i < 256; i++) {
            if (counts[i] > 0) {
                double p = (double)counts[i] / (double)total;
                entropy -= p * (log(p) / log(2.0));
            }
        }
    }

    double non_ascii_ratio = total > 0 ? ((double)non_ascii / (double)total) * 100.0 : 0.0;
    printf("{\"engine\":\"c-entropy\",\"bytes\":%lu,\"shannon_entropy\":%.3f,\"binary_ratio_pct\":%.2f}\n",
           total, entropy, non_ascii_ratio);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--entropy") == 0) {
        print_payload_entropy();
    } else {
        print_host_metrics();
    }
    return 0;
}
