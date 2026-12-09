package com.d3c0ix.guard.monitoring.persistence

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
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.SensorHealthStatus
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "monitoring_events")
data class MonitoringEventEntity(
    @PrimaryKey val eventId: String,
    val deviceId: String,
    val eventTs: Long,
    val monotonicTs: Long,
    val eventType: String,
    val sensorId: String,
    val collectionMethod: String,
    val coverageScope: String,
    val sourcePackage: String?,
    val sourceUid: Int?,
    val destinationHost: String?,
    val destinationIp: String?,
    val destinationPort: Int?,
    val protocol: String?,
    val payloadHash: String?,
    val sanitisedMetadata: String,
    val evidenceRefs: String,
    val riskSignals: String,
    val detectionVersion: String,
    val sensorHealth: String,
    val uploadStatus: String,
) {
    fun toDomain(): MonitoringEvent = MonitoringEvent(
        eventId = eventId,
        deviceId = deviceId,
        eventTs = eventTs,
        monotonicTs = monotonicTs,
        eventType = runCatching { MonitoringEventType.valueOf(eventType) }
            .getOrDefault(MonitoringEventType.DEVICE_STATE_CHANGED),
        sensorId = sensorId,
        collectionMethod = collectionMethod,
        coverageScope = coverageScope,
        sourcePackage = sourcePackage,
        sourceUid = sourceUid,
        destinationHost = destinationHost,
        destinationIp = destinationIp,
        destinationPort = destinationPort,
        protocol = protocol,
        payloadHash = payloadHash,
        sanitisedMetadata = sanitisedMetadata,
        evidenceRefs = evidenceRefs,
        riskSignals = riskSignals,
        detectionVersion = detectionVersion,
        sensorHealth = runCatching { SensorHealthStatus.valueOf(sensorHealth) }
            .getOrDefault(SensorHealthStatus.ACTIVE),
        uploadStatus = uploadStatus,
    )

    companion object {
        fun fromDomain(e: MonitoringEvent): MonitoringEventEntity = MonitoringEventEntity(
            eventId = e.eventId,
            deviceId = e.deviceId,
            eventTs = e.eventTs,
            monotonicTs = e.monotonicTs,
            eventType = e.eventType.name,
            sensorId = e.sensorId,
            collectionMethod = e.collectionMethod,
            coverageScope = e.coverageScope,
            sourcePackage = e.sourcePackage,
            sourceUid = e.sourceUid,
            destinationHost = e.destinationHost,
            destinationIp = e.destinationIp,
            destinationPort = e.destinationPort,
            protocol = e.protocol,
            payloadHash = e.payloadHash,
            sanitisedMetadata = e.sanitisedMetadata,
            evidenceRefs = e.evidenceRefs,
            riskSignals = e.riskSignals,
            detectionVersion = e.detectionVersion,
            sensorHealth = e.sensorHealth.name,
            uploadStatus = e.uploadStatus,
        )
    }
}

@Dao
interface MonitoringEventDao {
    @Query("SELECT * FROM monitoring_events ORDER BY eventTs DESC LIMIT 200")
    fun observeRecent(): Flow<List<MonitoringEventEntity>>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(event: MonitoringEventEntity)

    @Query("SELECT * FROM monitoring_events WHERE uploadStatus = 'PENDING_SYNC' ORDER BY eventTs ASC LIMIT :limit")
    suspend fun fetchPendingSync(limit: Int = 50): List<MonitoringEventEntity>

    @Query("UPDATE monitoring_events SET uploadStatus = 'UPLOADED' WHERE eventId IN (:ids)")
    suspend fun markUploaded(ids: List<String>)

    @Query(
        "DELETE FROM monitoring_events WHERE eventId NOT IN (SELECT eventId FROM monitoring_events ORDER BY eventTs DESC LIMIT :maxRows)"
    )
    suspend fun pruneToBoundedQueue(maxRows: Int = 2000)

    @Query("DELETE FROM monitoring_events WHERE sensorId = :sensorId")
    suspend fun deleteBySensor(sensorId: String)
}

@Database(entities = [MonitoringEventEntity::class], version = 1, exportSchema = false)
abstract class MonitoringDatabase : RoomDatabase() {
    abstract fun monitoringEventDao(): MonitoringEventDao

    companion object {
        @Volatile
        private var INSTANCE: MonitoringDatabase? = null

        fun getInstance(context: Context): MonitoringDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    MonitoringDatabase::class.java,
                    "d3c0ix_monitoring.db",
                ).build().also { INSTANCE = it }
            }
        }
    }
}

