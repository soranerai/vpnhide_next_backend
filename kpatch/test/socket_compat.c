/* Exercise legacy and modern compat getsockopt on an inherited TCP socket. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    struct sockaddr_in dst = {0};
    struct tcp_info root_info = {0};
    socklen_t len = sizeof(root_info);
    int fd = socket(AF_INET, SOCK_STREAM, 0), mtu = 0, status;
    pid_t pid;
    struct timeval timeout = {.tv_sec = 4};
    if (fd < 0 || sizeof(void *) != 4) return 1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) return 1;
    dst.sin_family = AF_INET;
    dst.sin_port = htons(45678);
    if (inet_pton(AF_INET, "10.77.0.2", &dst.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&dst, sizeof(dst)) ||
        getsockopt(fd, IPPROTO_TCP, TCP_INFO, &root_info, &len)) return 1;
    len = sizeof(mtu);
    if (getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &len) || mtu != 1200) {
        fprintf(stderr, "compat fixture IP_MTU=%d errno=%d\n", mtu, errno);
        return 1;
    }
    pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        struct tcp_info info = {0};
        unsigned char short_info[sizeof(info)] = {0};
        int mss = 0;
        socklen_t size = sizeof(info);
        if (setuid(115555) || getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size)) _exit(1);
        size = sizeof(mtu);
        if (getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &size)) _exit(1);
        size = sizeof(mss);
        if (getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, &size)) _exit(1);
        if (mtu != 1500 || info.tcpi_pmtu != 1500 || info.tcpi_snd_mss != (unsigned)mss ||
            info.tcpi_rcv_mss != root_info.tcpi_rcv_mss || info.tcpi_snd_mss <= root_info.tcpi_snd_mss) {
            dprintf(2, "compat TCP mtu=%d pmtu=%u snd=%u maxseg=%d rcv=%u root=%u/%u\n",
                    mtu, info.tcpi_pmtu, info.tcpi_snd_mss, mss, info.tcpi_rcv_mss,
                    root_info.tcpi_snd_mss, root_info.tcpi_rcv_mss);
            _exit(1);
        }
        for (size = offsetof(struct tcp_info, tcpi_snd_mss) + 1;
             size <= offsetof(struct tcp_info, tcpi_snd_mss) + sizeof(uint32_t);) {
            socklen_t requested = size, got = size;
            if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, short_info, &got) || got != requested ||
                memcmp(short_info + offsetof(struct tcp_info, tcpi_snd_mss),
                       (char *)&info + offsetof(struct tcp_info, tcpi_snd_mss),
                       requested - offsetof(struct tcp_info, tcpi_snd_mss))) _exit(1);
            size++;
        }
        _exit(0);
    }
    if (waitpid(pid, &status, 0) != pid) return 1;
    (void)send(fd, "x", 1, 0);
    close(fd);
    return !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}
