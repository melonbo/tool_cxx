#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTextEdit>
#include <QMap>
#include <QEvent>
#include <QBoxLayout>
#include <QFileDialog>
#include "cppfileparser.h"
#include "pyfileparser.h"
#include "databasehandler.h"

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

// 自定义TextEdit类，用于存储原始字符串和处理双击事件
class CustomTextEdit : public QTextEdit
{
    Q_OBJECT

public:
    explicit CustomTextEdit(QWidget *parent = nullptr);
    ~CustomTextEdit();

    // 设置原始字符串
    void setOriginalText(const QString &text);
    // 获取原始字符串
    QString originalText() const;
    // 进入编辑模式
    void enterEditMode();
    // 退出编辑模式，saveChanges参数指示是否保存修改
    void exitEditMode(bool saveChanges = true);
    // 是否处于编辑模式
    bool isInEditMode() const;

signals:
    // 编辑完成信号
    void editingFinished();

protected:
    // 处理双击事件
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    // 处理焦点失去事件
    void focusOutEvent(QFocusEvent *event) override;
    // 处理按键事件
    void keyPressEvent(QKeyEvent *event) override;
    // 处理大小调整事件
    void resizeEvent(QResizeEvent *event) override;

private:
    QString m_originalText; // 存储原始字符串
    bool m_isEditing;       // 编辑模式标志
};

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    // 处理TextEdit编辑完成事件
    void onTextEditEditingFinished();
    // 解析文件
    void parseFile();
    // 保存文件
    void saveFile();
    void saveDB();
    void saveHtml(QString filePath, QString content);
    QString createDataMarkdownHtml();
    QString createDataMarkdownHtml_02();
    void insertBlock();
    void deleteBlock();
    void insertItemToDB();
    void deletelastItemInDB();

protected:
    // 处理按键事件
    void keyPressEvent(QKeyEvent *event) override;

private:
    Ui::MainWindow *ui;
    QVector<stCodeBlock> dbBlocks;
    QString fileNameOpened;
    // 管理所有CustomTextEdit和它们的原始字符串
    QMap<CustomTextEdit*, QString> m_textEditMap;
    // 用于记录上次打开的目录
    QString lastDir;
    // C++文件解析器
    CppFileParser m_cppParser;
    // Python文件解析器
    PyFileParser m_pyParser;
    // 数据库操作类
    DatabaseHandler m_dbHandler;
    // 代码段的数量
    int m_blocks = 0;
    // 创建新的TextEdit并添加到布局
    void createNewTextEdit(QVBoxLayout *layout, const QString &initialText = "");
    // 删除布局中最后一个TextEdit
    void deleteLastTextEdit(QVBoxLayout *layout);
    // 解析C/C++文件并显示结果
    void showCppParsedResult(const QString &filePath);
    // 解析python文件并显示结果
    void showPyParsedResult(const QString &filePath);
    // 解析database文件并显示结果
    void showDBParsedResult();
};
#endif // MAINWINDOW_H
