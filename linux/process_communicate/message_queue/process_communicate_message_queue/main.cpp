#include <iostream>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <mqueue.h>
#include <fcntl.h>
#include <sys/stat.h>

#define QUEUE_NAME "/my_queue"
#define MAX_MSG_SIZE 256
#define MAX_MESSAGES 10

// Error handling macro
#define CHECK_ERROR(x) if ((x) == -1) { perror(#x); exit(EXIT_FAILURE); }

void parent_process(mqd_t mq);
void child_process(mqd_t mq);

int main() {
    // 消息队列属性
    struct mq_attr attr;
    attr.mq_flags = 0;      // 队列属性标志
    attr.mq_maxmsg = MAX_MESSAGES;  // 最大消息数
    attr.mq_msgsize = MAX_MSG_SIZE; // 单个消息的最大字节数
    attr.mq_curmsgs = 0;    // 当前消息数

    // 创建消息队列
    mqd_t mq = mq_open(QUEUE_NAME, O_CREAT | O_RDWR, 0666, &attr);
    CHECK_ERROR(mq);

    // 创建子进程
    pid_t pid = fork();
    CHECK_ERROR(pid);

    if (pid > 0) {  // 父进程
        parent_process(mq);
    } else if (pid == 0) {  // 子进程
        child_process(mq);
    }

    // 关闭消息队列
    mq_close(mq);

    // 删除消息队列
    mq_unlink(QUEUE_NAME);

    return 0;
}

void parent_process(mqd_t mq) {
    const char *msg = "Hello from parent!";

    // 向消息队列发送消息
    CHECK_ERROR(mq_send(mq, msg, strlen(msg) + 1, 0)); // 0 优先级

    std::cout << "Parent: Message sent to queue" << std::endl;

    // 等待子进程接收并打印消息
    sleep(2);
}

void child_process(mqd_t mq) {
    char buffer[MAX_MSG_SIZE];

    // 从消息队列接收消息
    ssize_t bytes_received = mq_receive(mq, buffer, MAX_MSG_SIZE, NULL);
    CHECK_ERROR(bytes_received);

    std::cout << "Child: Received message: " << buffer << std::endl;

    // 向消息队列发送确认消息
    const char *msg = "Hello from child!";
    CHECK_ERROR(mq_send(mq, msg, strlen(msg) + 1, 0));

    std::cout << "Child: Message sent to queue" << std::endl;
}
