#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QApplication>
#include <QDateTime>
#include <QMessageBox>
#include <QVBoxLayout>
#include <QChart>
#include <QChartView>
#include <QScatterSeries>
#include <QDateTimeAxis>
#include <QValueAxis>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    
    m_clipboard = QApplication::clipboard();
    setupChart();
    
    connect(ui->pasteButton, &QPushButton::clicked, this, &MainWindow::onPasteButtonClicked);
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::setupChart()
{
    m_chart = new QChart();
    m_chart->setTitle("时间戳散点图");
    m_chart->setAnimationOptions(QChart::NoAnimation);
    
    m_series = new QScatterSeries();
    m_series->setName("时间戳");
    m_series->setMarkerSize(8.0);
    m_series->setColor(QColor(65, 105, 225));
    
    m_chart->addSeries(m_series);
    
    m_axisX = new QDateTimeAxis();
    m_axisX->setTitleText("时间");
    m_axisX->setFormat("yyyy-MM-dd HH:mm");
    m_axisX->setTickCount(10);
    m_axisX->setLabelsAngle(45);
    
    m_axisY = new QValueAxis();
    m_axisY->setTitleText("Y轴");
    m_axisY->setLabelFormat("%d");
    m_axisY->setTickCount(5);
    
    m_chart->addAxis(m_axisX, Qt::AlignBottom);
    m_chart->addAxis(m_axisY, Qt::AlignLeft);
    
    m_series->attachAxis(m_axisX);
    m_series->attachAxis(m_axisY);
    
    m_chartView = new QChartView(m_chart);
    m_chartView->setRenderHint(QPainter::Antialiasing);
    
    QVBoxLayout *layout = new QVBoxLayout(ui->chartView);
    layout->addWidget(m_chartView);
}

void MainWindow::onPasteButtonClicked()
{
    QString text = m_clipboard->text();
    if (text.isEmpty()) {
        QMessageBox::warning(this, "警告", "剪贴板为空！");
        return;
    }
    qDebug() << text;
    parseTimestampsFromClipboard(text);
}

void MainWindow::parseTimestampsFromClipboard(const QString &text)
{
    m_series->clear();
    
    QStringList lines = text.split('\n', Qt::SkipEmptyParts);
    QList<QDateTime> timestamps;
    qDebug() << lines;
    
    for (const QString &line : lines) {
        QString trimmed = line.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        
        QDateTime dateTime = QDateTime::fromString(trimmed, "yyyy-MM-dd HH:mm:ss");
        if (dateTime.isValid()) {
            timestamps.append(dateTime);
        }
    }
    
    if (timestamps.isEmpty()) {
        QMessageBox::warning(this, "警告", "未找到有效的时间戳！\n格式应为: yyyy-MM-dd HH:mm:ss");
        return;
    }
    
    std::sort(timestamps.begin(), timestamps.end());
    
    for (int i = 0; i < timestamps.size(); ++i) {
        qint64 msecs = timestamps[i].toMSecsSinceEpoch();
        m_series->append(msecs, i + 1);
    }
    
    QDateTime minTime = timestamps.first();
    QDateTime maxTime = timestamps.last();
    
    qint64 minMsecs = minTime.toMSecsSinceEpoch();
    qint64 maxMsecs = maxTime.toMSecsSinceEpoch();
    
    m_axisX->setRange(QDateTime::fromMSecsSinceEpoch(minMsecs), QDateTime::fromMSecsSinceEpoch(maxMsecs));
    m_axisY->setRange(0, timestamps.size() + 1);
    
    qint64 totalSeconds = (maxMsecs - minMsecs) / 1000;
    qint64 totalHours = totalSeconds / 3600;
    
    if (totalHours > 0) {
        int tickCount = qMin(10, qMax(2, static_cast<int>(totalHours) + 1));
        m_axisX->setTickCount(tickCount);
    }
    
    m_chart->setTitle(QString("时间戳散点图 (共 %1 个数据点)").arg(timestamps.size()));
}
