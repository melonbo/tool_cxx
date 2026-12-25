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
    int shmid = shmget(key, SHM_SIZE, 0666);  // 获取共享内存
    if (shmid == -1) {
        std::cerr << "Failed to access shared memory" << std::endl;
        return 1;
    }

    // 附加共享内存
    char* shm_ptr = (char*)shmat(shmid, nullptr, 0);
    if (shm_ptr == (char*)-1) {
        std::cerr << "Failed to attach shared memory" << std::endl;
        return 1;
    }

    // 打开信号量
    sem_t* sem = sem_open(SEM_NAME, 0);
    if (sem == SEM_FAILED) {
        std::cerr << "Failed to open semaphore" << std::endl;
        return 1;
    }

    // 随机设置超时时间（2到3秒之间）
    std::srand(std::time(nullptr)); // 初始化随机种子
    int timeout_sec = 2 + std::rand() % 2; // 产生2到3秒之间的随机超时

    // 循环读取共享内存
    while (true) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);  // 获取当前时间
        ts.tv_sec += timeout_sec;  // 设置超时为当前时间加随机时间（2到3秒）

        if (sem_timedwait(sem, &ts) == 0) {  // 获取信号量
            std::cout << "Reader read: " << shm_ptr << std::endl;
            sem_post(sem);  // 释放信号量
        } else {
            if (errno == ETIMEDOUT) {
                std::cout << "Reader process timed out waiting for semaphore." << std::endl;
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

    // 关闭信号量
    sem_close(sem);
    return 0;
}
