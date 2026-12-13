#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

int main(void) {
    printf("uid=%u euid=%u\n", getuid(), geteuid());
    const char *stage = "socket";
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) goto fail;
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof info.ctl_name);
    stage = "CTLIOCGINFO";
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) goto fail;
    // Unit zero asks the kernel for a new interface, never an existing VPN.
    struct sockaddr_ctl addr = {.sc_len=sizeof addr, .sc_family=AF_SYSTEM,
        .ss_sysaddr=AF_SYS_CONTROL, .sc_id=info.ctl_id, .sc_unit=0};
    stage = "connect";
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) goto fail;
    char name[IFNAMSIZ] = {0};
    socklen_t len = sizeof name;
    stage = "UTUN_OPT_IFNAME";
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &len) < 0) goto fail;
    name[sizeof name-1]=0;
    unsigned idx = if_nametoindex(name);
    printf("created=%s index=%u\n", name, idx);
    if (close(fd) < 0) {perror("close"); return 2;}
    for (int i=0; i<40 && if_nametoindex(name); i++) usleep(50000);
    if (!idx || if_nametoindex(name)) {puts("cleanup unconfirmed"); return 3;}
    puts("closed and removed");
    return 0;
fail: {
    int err = errno;
    if (fd>=0) close(fd);
    fprintf(stderr,"%s: errno=%d %s\n",stage,err,strerror(err));
    return 1;
}}
