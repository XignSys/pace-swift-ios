import PACECrypto

extension MRZ {
    /// A date of the MRZ password in the form `YYMMDD` of the machine readable zone (ICAO 9303-3, section 4.8).
    ///
    /// Its characters are overwritten when it is released; ``MRZ`` consumes it. Noncopyable and not `Sendable`.
    public struct Date: ~Copyable {
        /// Offset of the year in `YYMMDD` (ICAO 9303-3, section 4.8).
        private static let yearOffset = 0

        /// Offset of the month in `YYMMDD` (ICAO 9303-3, section 4.8).
        private static let monthOffset = 2

        /// Offset of the day in `YYMMDD` (ICAO 9303-3, section 4.8).
        private static let dayOffset = 4

        /// The years a calendar date may have: four digits at most.
        private static let years = 0...9999

        /// The months of a year.
        private static let months = 1...12

        /// The longest month, for a date of birth with an unknown month.
        private static let longestMonth = 31

        /// Two-digit years are read in 2000 to 2099, where every year divisible by 4 is a leap year; an unknown year
        /// is read as the leap year 2000.
        private static let readCenturyStart = 2000

        /// The base of the digits of a date.
        private static let decimalBase = 10

        /// The six characters `YYMMDD`.
        var bytes: SecretBytes

        /// Creates the calendar date `day`.`month`.`year` in the Gregorian calendar; the zone keeps the last two digits
        /// of the year.
        ///
        /// - Parameters:
        ///   - year: The year, 0 to 9999.
        ///   - month: The month, 1 to 12.
        ///   - day: The day, which must exist in that month.
        /// - Throws: ``MRZ/DateInputError`` if a rule is broken.
        public init(year: Int, month: Int, day: Int) throws(DateInputError) {
            guard Self.years.contains(year) else {
                throw .yearOutOfRange
            }

            guard Self.months.contains(month) else {
                throw .monthOutOfRange
            }

            guard (1...Self.daysInMonth(month, year: year)).contains(day) else {
                throw .dayOutOfRange
            }

            var characters = SecretBytes(count: Format.dateLength)

            Self.put(year % (Self.decimalBase * Self.decimalBase), in: &characters, at: Self.yearOffset)
            Self.put(month, in: &characters, at: Self.monthOffset)
            Self.put(day, in: &characters, at: Self.dayOffset)
            bytes = characters
        }

        /// Creates the date from its ASCII bytes, see ``init(_:)``, and overwrites `date` with zero bytes, also when it
        /// is refused.
        ///
        /// Other copies of the array that share or shared its storage are not overwritten; pass an array that has no
        /// other copies.
        ///
        /// - Parameter date: The six characters; overwritten.
        /// - Throws: ``MRZ/DateInputError`` if a rule is broken.
        public init(takingOver date: inout [UInt8]) throws(DateInputError) {
            try self.init(SecretBytes(takingOver: &date))
        }

        /// Creates the date from its ASCII bytes as it appears in the machine readable zone: six characters `YYMMDD`
        /// (ICAO 9303-3, section 4.8).
        ///
        /// In a date of birth, an unknown year, month or day is given as two fillers `<<`; the date of expiry must be
        /// complete. Two-digit years are read as 2000 to 2099, so 29 February exists when `YY` is divisible by 4; with
        /// an unknown year it is accepted.
        ///
        /// - Parameter date: The six characters; released, and so overwritten, when they are refused.
        /// - Throws: ``MRZ/DateInputError`` if a rule is broken.
        public init(_ date: consuming SecretBytes) throws(DateInputError) {
            guard date.count == Format.dateLength else {
                throw .wrongLength
            }

            try Self.validate(date, at: 0)
            bytes = date
        }

        /// Overwrites the characters and ends the value.
        public consuming func wipe() {
            bytes.wipe()
        }

        /// Checks the date `YYMMDD` in `characters` at `start`, where unknown parts are allowed.
        static func validate(_ characters: borrowing SecretBytes, at start: Int) throws(DateInputError) {
            let year = try part(of: characters, at: start + yearOffset)
            let month = try part(of: characters, at: start + monthOffset)
            let day = try part(of: characters, at: start + dayOffset)

            if let month, !months.contains(month) {
                throw .monthOutOfRange
            }

            if let day, !(1...lastDay(year: year, month: month)).contains(day) {
                throw .dayOutOfRange
            }
        }

        /// The value of the two digits at `index`, or `nil` for the two fillers of an unknown part.
        private static func part(of characters: borrowing SecretBytes, at index: Int) throws(DateInputError) -> Int? {
            let first = characters.byte(at: index)
            let second = characters.byte(at: index + 1)

            if first == Format.filler && second == Format.filler {
                return nil
            }

            guard PasswordCharacters.isDigit(first) && PasswordCharacters.isDigit(second) else {
                throw .invalidPart
            }

            return Int(first - PasswordCharacters.zero) * decimalBase + Int(second - PasswordCharacters.zero)
        }

        /// The last day of `month` for a date read from the zone, where the year or the month may be unknown.
        private static func lastDay(year: Int?, month: Int?) -> Int {
            guard let month else {
                return longestMonth
            }

            return daysInMonth(month, year: readCenturyStart + (year ?? 0))
        }

        /// The number of days of `month` in the Gregorian calendar.
        private static func daysInMonth(_ month: Int, year: Int) -> Int {
            switch month {
            case 2:
                (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 ? 29 : 28
            case 4, 6, 9, 11:
                30
            default:
                longestMonth
            }
        }

        /// Writes `value`, below 100, as two digits into `characters` at `index`.
        private static func put(_ value: Int, in characters: inout SecretBytes, at index: Int) {
            characters.setByte(PasswordCharacters.zero + UInt8(value / decimalBase), at: index)
            characters.setByte(PasswordCharacters.zero + UInt8(value % decimalBase), at: index + 1)
        }
    }

    /// A rule of a date that the input breaks.
    public enum DateInputError: Error, Hashable, CustomStringConvertible {
        /// The input does not have six characters.
        case wrongLength

        /// A part of the date is neither two digits nor the two fillers of an unknown part of a date of birth.
        case invalidPart

        /// The year is not in 0 to 9999.
        case yearOutOfRange

        /// The month is not in 1 to 12.
        case monthOutOfRange

        /// The day does not exist in its month.
        case dayOutOfRange

        /// The rule, in English; never the input.
        public var description: String {
            switch self {
            case .wrongLength:
                "A date has six characters, YYMMDD."
            case .invalidPart:
                "Each part of a date must be two digits, or '<<' for an unknown part of a date of birth."
            case .yearOutOfRange:
                "The year must be 0 to 9999."
            case .monthOutOfRange:
                "The month of a date must be 1 to 12."
            case .dayOutOfRange:
                "The day of a date must exist in its month."
            }
        }
    }
}
