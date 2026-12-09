package com.d3c0ix.guard.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey val scanId: String,
    val target: String,
    val targetType: String,
    val sha256: String?,
    val localVerdict: String,
    val cloudVerdict: String?,
    val localEvidence: String,
    val cloudEvidence: String?,
    val riskScore: Int,
    val confidence: Double,
    val jobId: String?,
    val sessionId: String?,
    val status: String,
    val createdTsMs: Long,
    val updatedTsMs: Long,
)

@Dao
interface ScanHistoryDao {
    @Query("SELECT * FROM scan_history ORDER BY updatedTsMs DESC LIMIT 200")
    fun observeAll(): Flow<List<ScanHistoryEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(item: ScanHistoryEntity)

    @Query("UPDATE scan_history SET status = :status, cloudVerdict = :cloudVerdict, cloudEvidence = :cloudEvidence, jobId = :jobId, sessionId = :sessionId, updatedTsMs = :updatedTsMs WHERE scanId = :scanId")
    suspend fun updateCloudResult(
        scanId: String,
        status: String,
        cloudVerdict: String?,
        cloudEvidence: String?,
        jobId: String?,
        sessionId: String?,
        updatedTsMs: Long,
    )
}

@Database(entities = [ScanHistoryEntity::class], version = 1, exportSchema = false)
abstract class GuardDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao

    companion object {
        @Volatile
        private var INSTANCE: GuardDatabase? = null

        fun getInstance(context: Context): GuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    GuardDatabase::class.java,
                    "d3c0ix_guard.db",
                ).build().also { INSTANCE = it }
            }
        }
    }
}

