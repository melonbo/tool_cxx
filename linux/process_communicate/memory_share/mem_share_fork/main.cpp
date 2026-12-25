#include <iostream>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <unistd.h>
#include <cstring>
#include <semaphore.h>
#include <fcntl.h>
#include <sys/wait.h>

#define SHM_SIZE 1024  // 共享内存大小
#define SEM_NAME "/my_semaphore"  // 信号量名字

int main() {
    // 创建共享内存
    key_t key = ftok("/tmp", 'R');
    int shmid = shmget(key, SHM_SIZE, 0666 | IPC_CREAT);
    if (shmid == -1) {
        std::cerr << "Failed to create shared memory" << std::endl;
        return 1;
    }

    // 附加共享内存
    char* shm_ptr = (char*)shmat(shmid, nullptr, 0);
    if (shm_ptr == (char*)-1) {
        std::cerr << "Failed to attach shared memory" << std::endl;
        return 1;
    }

    // 创建/打开信号量
    sem_t* sem = sem_open(SEM_NAME, O_CREAT, 0666, 1);
    if (sem == SEM_FAILED) {
        std::cerr << "Failed to open semaphore" << std::endl;
        return 1;
    }

    // 使用 fork 创建子进程
    pid_t pid = fork();

    if (pid < 0) {
        std::cerr << "Fork failed" << std::endl;
        return 1;
    }

    if (pid == 0) {
        // 子进程：读取共享内存
        while(true){
            // 设置超时时间（比如5秒）
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);  // 获取当前时间
            ts.tv_sec += 3;  // 设置超时为当前时间加5秒

            int result = sem_timedwait(sem, &ts);
            if (result == 0) {
                // 获取信号量成功
                std::cout << "Semaphore acquired successfully!" << std::endl;
                std::cout << "Child process reading: " << shm_ptr << std::endl;
                sem_post(sem);  // 释放信号量（解锁）
            } else {
                // 获取信号量失败，检查是否是超时
                if (errno == ETIMEDOUT) {
                    std::cout << "child: Timed out waiting for semaphore." << std::endl;
                } else {
                    perror("child: sem_timedwait failed");
                }
            }
        }
    } else {
//        sleep(20);
        // 父进程：写入共享内存
        while(true){
            // 设置超时时间（比如5秒）
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);  // 获取当前时间
            ts.tv_sec += 5;  // 设置超时为当前时间加5秒
sleep(1);
            int result = sem_timedwait(sem, &ts);
//            sem_wait(sem);
//            int result=0;
            if (result == 0) {
                // 获取信号量成功
                const char* message = "Hello from parent process!";
                std::memcpy(shm_ptr, message, std::strlen(message) + 1);
                std::cout << "Parent process wrote: " << message << std::endl;
                sem_post(sem);  // 释放信号量（解锁）
            } else {
                // 获取信号量失败，检查是否是超时
                if (errno == ETIMEDOUT) {
                    std::cout << "parent: Timed out waiting for semaphore." << std::endl;
                } else {
                    perror("parent: sem_timedwait failed");
                }
            }
        }

        // 等待子进程完成
        wait(NULL);

        // 清理共享内存
        if (shmdt(shm_ptr) == -1) {
            std::cerr << "Failed to detach shared memory in parent" << std::endl;
            return 1;
        }

        // 删除共享内存
        if (shmctl(shmid, IPC_RMID, nullptr) == -1) {
            std::cerr << "Failed to remove shared memory" << std::endl;
            return 1;
        }

        // 删除信号量
        sem_unlink(SEM_NAME);
    }

    // 关闭信号量
    sem_close(sem);
    return 0;
}
