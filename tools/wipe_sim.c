#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    const char *names[] = {"modem","fsc","ssd","sbl1","sbl1bak","rpm","rpmbak","tz","tzbak",
        "devcfg","devcfgbak","dsp","modemst1","modemst2","DDR","fsg","sec","splash","aboot",
        "abootbak","boot","recovery","devinfo","system","cache","persist","misc","keystore",
        "config","oem","limits","mota","dip","mdtp","syscfg","mcfg","lksecapp","lksecappbak",
        "cmnlib","cmnlibbak","cmnlib64","cmnlib64bak","keymaster","keymasterbak","apdp",
        "msadp","dpo","cust","userdata"};
    int n = sizeof(names)/sizeof(names[0]);
    char path[256], link[256];
    int wrote = 0, linked = 0, failed = 0;
    for (int i = 0; i < n; i++) {
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", names[i]);
        ssize_t r = readlink(path, link, sizeof(link)-1);
        if (r > 0) { link[r]=0; linked++; } else link[0]=0;
        int fd = open(path, O_WRONLY);
        if (fd < 0) { failed++; continue; }
        char buf[64]; int len = snprintf(buf,sizeof(buf),"WIPED:%s",names[i]);
        if (write(fd, buf, len) == len) wrote++;
        close(fd);
    }
    printf("readlink_ok=%d wrote=%d failed=%d\n", linked, wrote, failed);
    return 0;
}