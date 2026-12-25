#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QDir>

MainWindow::MainWindow(QWidget *parent) :
    QMainWindow(parent),
    ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    initGui();
    rootNode = new TreeNode("/", "");
    rootNode->depth = 0;
    openDB();
    calcAllDirectorySize();
    listDirectory("/");
    ui->label_path->setText("/");
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::initGui()
{
    this->setWindowTitle("baidu netdisk database browser");
    this->centralWidget()->setLayout(ui->verticalLayout);
    this->setFixedSize(900,600);

    ui->tableWidget->setColumnHidden(2, true);
    ui->tableWidget->setColumnHidden(3, true);
    ui->tableWidget->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->tableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);

    ui->tableWidget->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    ui->tableWidget->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);

    ui->tableWidget->horizontalHeader()->setSectionsClickable(true);
    connect(ui->tableWidget->horizontalHeader(), &QHeaderView::sectionClicked, this, this->sortTableColumn);

}

void MainWindow::openDB()
{
    db = QSqlDatabase::addDatabase("QSQLITE");
    db.setDatabaseName("./BaiduYunCacheFileV0.db");

    if (!db.open()) {
        qDebug() << "Error: Unable to open database";
        return;
    }else{
        qDebug() << "open database success";
    }
}

void MainWindow::closeDB()
{
    if(db.isOpen())
        db.close();
}

int countBits(int num) {
    int count = 0;

    while (num != 0) {
        // 通过右移运算将最低位逐个移除
        num >>= 1;
        ++count;
    }

    return count;
}

void MainWindow::listDirectory(QString dir)
{
    QList<TreeNode*>list;
    for(QList<TreeNode*>::iterator it=fileNodeList.begin(); it!=fileNodeList.end(); ++it){
        TreeNode* node_child = *it;
        if(node_child->m_parent.compare(dir)==0)
            list.push_back(node_child);
    }

    while(ui->tableWidget->rowCount() > 0)
        ui->tableWidget->removeRow(0);

    int count = list.size();
    ui->tableWidget->setRowCount(count);

    qDebug() << "list dir " << dir << "count: " <<count;
    int i=0;
    for(QList<TreeNode*>::iterator it=list.begin(); it!=list.end(); ++it){
        TreeNode* node = *it;
        ui->tableWidget->setItem(i, 0, new QTableWidgetItem(node->m_name));

        QString s_size;
        QString t_size = QString::number(node->size);
        int n_size = t_size.length();
        qDebug() << node->size << "  " << n_size;
        float f_size;
        if(node->size > G_BYTE){
            f_size = (float)node->size/G_BYTE;
            s_size = QString::number(f_size, 'f', 2) + "GB";
            t_size = QString("d+") + QString::number(n_size) + "+" + QString::number(node->size);
        }
        else if(node->size > M_BYTE){
            f_size = (float)node->size/M_BYTE;
            s_size = QString::number(f_size, 'f', 2) + "MB";
            t_size = QString("c+") + QString::number(n_size) + "+" + QString::number(node->size);
        }
        else if(node->size > K_BYTE){
            f_size = (float)node->size/K_BYTE;
            s_size = QString::number(f_size, 'f', 2) + "KB";
            t_size = QString("b+") + QString::number(n_size) + "+" + QString::number(node->size);
        }
        else
        {
            s_size = QString::number(node->size) + "B";
            t_size = QString("a+") + QString::number(n_size) + "+" + QString::number(node->size);
        }

        ui->tableWidget->setItem(i, 1, new QTableWidgetItem(s_size));
        if(node->isdir)
            ui->tableWidget->setItem(i, 2, new QTableWidgetItem("dir"));
        else
            ui->tableWidget->setItem(i, 2, new QTableWidgetItem("file"));

        ui->tableWidget->setItem(i, 3, new QTableWidgetItem(t_size));
        qDebug() << node->m_name << node->size;
        i++;
    }
}

int64_t MainWindow::calcDirectorySize(const char *dir)
{

}

void MainWindow::calcAllDirectorySize()
{
    rootNode->size = 0;
    fileNodeList.clear();
    directoryHash.clear();
    directoryHash.insert("/", rootNode);

    int max_depth = 0;
    QSqlQuery query(db);
    QString select_sql = QString("SELECT * FROM cache_file");
    if(!query.exec(select_sql))
        return;

    QTime start = QTime::currentTime();
    // 处理查询结果
    while (query.next()) {
        bool isDir = query.value("isdir").toBool();
        QString server_filename = query.value("server_filename").toString();
        QString parent_path = query.value("parent_path").toString();
        uint64_t file_size = query.value("file_size").toLongLong();
        TreeNode* node = new TreeNode(server_filename, parent_path);
        node->depth = parent_path.count('/');
        node->size = file_size;
        node->isdir = isDir;

        if(isDir)
            server_filename = server_filename + "/";

        if(node->depth>max_depth)
            max_depth=node->depth;

        fileNodeList.push_back(node);
        directoryHash.insert(parent_path+server_filename, node);

    }
    QTime finish = QTime::currentTime();
    qDebug() << QString("file num %1, use time %3ms").arg(fileNodeList.size()).arg(start.msecsTo(finish));

    //build tree
    start = QTime::currentTime();
    for(QList<TreeNode*>::iterator it=fileNodeList.begin(); it!=fileNodeList.end(); ++it){
        TreeNode* node_child = *it;
        if(!node_child->isdir) continue;

        QString parent = node_child->m_parent;

        TreeNode* node_parent = directoryHash.value(parent);
        node_parent->addChild(node_child);
    }
    finish = QTime::currentTime();
    qDebug() << QString("build tree, use time %1ms").arg(start.msecsTo(finish));

    query.first();
    start = QTime::currentTime();
    //calc dir size
    qDebug() << "max depth is " << max_depth;
    for(int i=max_depth; i>=0; i--)
    {
        for(QList<TreeNode*>::iterator it=fileNodeList.begin(); it!=fileNodeList.end(); ++it){
            TreeNode* node_child = *it;
            QString parent = node_child->m_parent;

            if(node_child->depth == i)
            {
                TreeNode* node_parent = directoryHash.value(parent);
                node_parent->size += node_child->size;
                //qDebug() << "file size " << node_child->m_name << node_child->size;
            }
        }
    }
    finish = QTime::currentTime();
    qDebug() << QString("calc all dir size, use time %1ms").arg(start.msecsTo(finish));

    qDebug() << "dir root size " << directoryHash.value("/")->size;
    float f_size = (float)directoryHash.value("/")->size/G_BYTE;
    QString s_size = QString::number(f_size, 'f', 2) + "GB";
//    ui->statusBar->setToolTip(QString("total size: %1GB").arg(s_size));

    QStatusBar *statusBar = new QStatusBar(this);
    this->setStatusBar(statusBar);

    // 创建标签并将其添加到状态栏
    QLabel *statusLabel = new QLabel(QString("total size: %1").arg(s_size));
    statusBar->addWidget(statusLabel);
}

void MainWindow::totalSize()
{
    QSqlQuery query(db);
    int64_t size = 0;
    QString select_sql = QString("SELECT * FROM cache_file WHERE \"parent_path\" = '/'");

    //QString select_sql = "SELECT * FROM cache_file";
    if (query.exec(select_sql)) {
        QTime start = QTime::currentTime();
        // 处理查询结果
        while (query.next()) {
            int file_size = query.value("file_size").toInt();
            //QString server_filename = query.value("server_filename").toString();
            size += file_size;
            //qDebug() << "id:" << id << "file_size:" << file_size << " server_filename:" << server_filename;
        }
        QTime finish = QTime::currentTime();
        qDebug() << "use time seconds: " << start.secsTo(finish);
    } else {
        qDebug() << "Error executing query: " << query.lastError().text();
    }
    printf("total file size %lldB, %lldKB, %lldMB, %lldGB, %lldTB\n", size, size/1024, size/1024/1024, size/1024/1024/1024, size/1024/1024/1024/1024);
}


void MainWindow::on_tableWidget_itemDoubleClicked(QTableWidgetItem *item)
{

}

void MainWindow::on_tableWidget_cellDoubleClicked(int row, int column)
{
    QTableWidgetItem* item;
    item = ui->tableWidget->item(row, 2);
    if(item->text().compare("file")==0) return;
    item = ui->tableWidget->item(row, 0);
    QString path_relative = item->text();
    QString path_absolute = ui->label_path->text() + path_relative + "/";
    ui->label_path->setText(path_absolute);
    listDirectory(path_absolute);
}

void MainWindow::on_pushButton_up_catalog_clicked()
{
    QString str = ui->label_path->text();
    if(str.compare("/")==0) return;
    if(str.endsWith('/')) str.remove(-1,1);
    int last_index = str.lastIndexOf('/');
    str = str.left(last_index+1);
    ui->label_path->setText(str);
    listDirectory(str);
}

void MainWindow::on_pushButton_update_clicked()
{
    openDB();

    calcAllDirectorySize();
    listDirectory("/");
    ui->label_path->setText("/");
}

void MainWindow::keyPressEvent(QKeyEvent *event)
{
    switch(event->key()){
        case Qt::Key_Escape:
            this->close();
            break;
        case Qt::Key_Backspace:
            on_pushButton_up_catalog_clicked();
            break;
        default:
            QWidget::keyPressEvent(event);
    }
}

void MainWindow::sortTableColumn(int index)
{
    if(index==1) index = 3;
    ui->tableWidget->sortItems(index);
    ui->tableWidget->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    ui->tableWidget->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);
}
