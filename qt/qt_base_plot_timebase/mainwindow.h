#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QWidget>
#include <QPair>
#include <QVector>
#include <QDateTime>

namespace Ui {
class MainWindow;
}

// 自绘散点图控件：x 轴为时间戳，y 轴为时间戳出现的序号
class ScatterPlotWidget : public QWidget
{
    Q_OBJECT
public:
    explicit ScatterPlotWidget(QWidget *parent = nullptr);
    void setPoints(const QVector<QPair<qint64, int>> &points);

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    QVector<QPair<qint64, int>> m_points; // first: 时间戳秒数, second: 序号
};

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void onDrawClicked();

private:
    Ui::MainWindow *ui;
    class QPlainTextEdit *m_inputEdit;
    ScatterPlotWidget *m_plotWidget;
};

#endif // MAINWINDOW_H
