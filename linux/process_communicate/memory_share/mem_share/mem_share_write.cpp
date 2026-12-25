#include <iostream>
#include <cstring>
#include <unistd.h>
#include <sys/shm.h>
#include <sys/ipc.h>
#include <semaphore.h>
#include <fcntl.h>
#include <errno.h>
#include <cstdlib>
#include <ctime>

#define SHM_SIZE 1024
#define SEM_NAME "/my_semaphore1"

int main() {
    key_t key = ftok("/tmp", 'R');  // 使用文件路径生成键值
    int shmid = shmget(key, SHM_SIZE, 0666 | IPC_CREAT);  // 创建共享内存
    if (shmid == -1) {
        std::cerr << "Failed to create shared memory" << std::endl;
        return 1;
    }

    // 附加共享内存
    char *shm_ptr = (char *)shmat(shmid, nullptr, 0);
    if (shm_ptr == (char *)-1) {
        std::cerr << "Failed to attach shared memory" << std::endl;
        return 1;
    }

    // 创建/打开信号量
    sem_t* sem = sem_open(SEM_NAME, O_CREAT, 0666, 1);
    if (sem == SEM_FAILED) {
        std::cerr << "Failed to open semaphore" << std::endl;
        return 1;
    }

    // 随机设置超时时间（2到3秒之间）
    std::srand(std::time(nullptr)); // 初始化随机种子
    int timeout_sec = 2 + std::rand() % 2; // 产生2到3秒之间的随机超时

    // 写入共享内存
    while (true) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);  // 获取当前时间
        ts.tv_sec += timeout_sec;  // 设置超时为当前时间加随机时间（2到3秒）

        time_t rawTime; // 使用秒数初始化时间
        time(&rawTime);
        struct tm* timeInfo = std::localtime(&rawTime); // 转换为本地时间
        char date_time[1024];
        sprintf(date_time, "parent time: %04d-%02d-%02d %02d:%02d:%02d", timeInfo->tm_year+1900, timeInfo->tm_mon+1, timeInfo->tm_yday, timeInfo->tm_hour, timeInfo->tm_min, timeInfo->tm_sec);

        if (sem_timedwait(sem, &ts) == 0) {  // 获取信号量
            const char* message = "Hello from parent process!";
            std::memcpy(shm_ptr, date_time, std::strlen(date_time) + 1);
            std::cout << "Parent process wrote: " << date_time << std::endl;
            sem_post(sem);  // 释放信号量
        } else {
            if (errno == ETIMEDOUT) {
                std::cout << "Parent process timed out waiting for semaphore." << std::endl;
            } else {
                perror("sem_timedwait failed");
            }
        }

        // 稍微等待模拟其他工作
        sleep(1);
    }

    // 分离共享内存
    if (shmdt(shm_ptr) == -1) {
        std::cerr << "Failed to detach shared memory" << std::endl;
        return 1;
    }

    return 0;
}
