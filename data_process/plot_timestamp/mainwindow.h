#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QClipboard>

QT_BEGIN_NAMESPACE
class QChart;
class QChartView;
class QScatterSeries;
class QDateTimeAxis;
class QValueAxis;
QT_END_NAMESPACE

class QChart;
class QChartView;
class QScatterSeries;
class QDateTimeAxis;
class QValueAxis;

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void onPasteButtonClicked();

private:
    Ui::MainWindow *ui;
    QChart *m_chart;
    QChartView *m_chartView;
    QScatterSeries *m_series;
    QDateTimeAxis *m_axisX;
    QValueAxis *m_axisY;
    QClipboard *m_clipboard;

    void parseTimestampsFromClipboard(const QString &text);
    void setupChart();
};
#endif // MAINWINDOW_H
