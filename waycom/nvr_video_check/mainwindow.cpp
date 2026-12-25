#include "mainwindow.h"
#include "ui_mainwindow.h"

#include "QSsh/Channel.h"
#include "QSsh/Client.h"
#include "QSsh/Process.h"


MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    timer = new QTimer(this);
    connect(timer, SIGNAL(timeout()), this, SLOT(slot_timer()));
    timer->start(1000);
}

MainWindow::~MainWindow()
{
    delete ui;
}

void ssh_login()
{
    QSsh::Settings settings;
    settings.user = "pi";

    QSsh::Client client(settings);

    QEventLoop loop;

    auto runCommand = [&client, &loop]() {
        auto process = client.createProcess("ls -al");

        //See the output of the command
        QObject::connect(process, &QSsh::Process::newChannelData,
                         &loop, [process](QByteArray data, const int stream_id)
                         {
                             qDebug().noquote() << "id:" << stream_id << data;
                         });

        QObject::connect(process, &QSsh::Process::processStateChanged,
                         &loop, [&loop, process, &client](QSsh::Process::ProcessStates state)
                         {
                             //Close the connection once the process has finished
                             if(state == QSsh::Process::Finished) {
                                 qDebug() << "Finished!";

                                 process->deleteLater();
                                 client.disconnect();
                                 loop.quit();
                             }
                         });

        //Start the process, on the remote
        process->open();
    };

    QObject::connect(&client, &QSsh::Client::sessionStateChanged,
                     &loop, [&loop, &client, runCommand](const int state)
                     {
                         if(state == QSsh::Client::Established) {
                             qDebug() << "Running command!";
                             runCommand();
                         }
                     });

    client.connectToHost(QHostAddress("172.16.43.21"), 22);
    client.waitForConnected(3000);

    //All the conncections are async so we need to do it on the event loop
    loop.exec();
}

void MainWindow::slot_timer()
{
    timer->stop();
    qDebug() << "start ssh";
    ssh_login();
}
