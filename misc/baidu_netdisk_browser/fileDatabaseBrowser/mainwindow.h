#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTableWidgetItem>
#include <QtSql>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QDebug>
#include <QTime>
#include <QList>
#include <QMap>
#include <QPair>

namespace Ui {
class MainWindow;
}

#define K_BYTE 1024
#define M_BYTE (1024*1024)
#define G_BYTE (1024*1024*1024)
#define T_BYTE (1024*1024*1024*1024)

class TreeNode{
public:
    TreeNode(QString name, QString parent) : m_name(name),m_parent(parent){
        size = 0;
    }
    void addChild(TreeNode* child){
        children.append(child);
    }

    const TreeNode* getTreeNode(const QString name)const{
        if(m_name.compare(name)==0)
        {
            return this;
        }

        for(const auto *child : children){
            if(child->m_name.compare(name)==0)
                return child;
            else
                child->getTreeNode(name);
        }
        return nullptr;
    }

    // 递归遍历树
    void traverseTree(int level = 0) const {
        for (const auto *child : children) {
            child->traverseTree(level + 2);
        }
    }

    printTree(int level=0)const{
        qDebug().noquote().nospace() << QString(level, ' ') << m_name;
        for (const auto *child : children) {
            child->printTree(level + 2);
        }
    }

public:
    QString m_name;
    QString m_parent;
    uint64_t size;
    bool isdir;
    int depth;

private:
    QList<TreeNode*>children;
};

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = 0);
    ~MainWindow();

    void initGui();
    void openDB();
    void closeDB();
    void listDirectory(QString dir);
    void totalSize();
    int64_t calcDirectorySize(const char* dir);
    void calcAllDirectorySize();



    QSqlDatabase db;
    QList<TreeNode*>fileNodeList;
    QHash<QString, TreeNode*> directoryHash;

protected:
    void keyPressEvent(QKeyEvent *event);

private slots:
    void on_tableWidget_itemDoubleClicked(QTableWidgetItem *item);

    void on_tableWidget_cellDoubleClicked(int row, int column);

    void on_pushButton_up_catalog_clicked();

    void on_pushButton_update_clicked();

    void sortTableColumn(int index);

private:
    Ui::MainWindow *ui;
    TreeNode *rootNode;
};

#endif // MAINWINDOW_H
