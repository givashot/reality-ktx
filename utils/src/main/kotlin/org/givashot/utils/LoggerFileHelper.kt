package org.givashot.utils

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

fun main() {
    exportConnectionLogs(
        13,
        Path.of("D:\\IdeaProjects\\reality-ktx\\speed-log.txt"),
        Path.of("D:\\IdeaProjects\\reality-ktx\\speed-log-13.txt"),
    )
}

fun exportConnectionLogs(connNum: Long, srcLogFile: Path, dstLogFile: Path) {
    Files.newBufferedReader(srcLogFile, StandardCharsets.UTF_8).use { reader ->
        Files.newBufferedWriter(
            dstLogFile,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE,
            StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE
        ).use { writer ->
            while (true) {
                val line = reader.readLine() ?: break
                if (line.contains("#$connNum#") ||
                    line.contains("connectionNum = #$connNum")
                ) {
                    writer.write(line)
                    writer.newLine()
                }
            }
        }
    }
}
