using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace ptt
{
    using System;
    
    using System.Collections;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Reflection;
    using System.Security.Cryptography;
    using System.Text;


    public class FileInspectionResult
    {
        public string RootTypeName { get; set; } = "Unknown";
        public List<string> DetectedSections { get; set; } = new List<string>();
        public string SecurityStatus { get; set; } = "Unprotected (Regular)";
        public bool IsCorrupted { get; set; } = false;
        public List<string> Signers { get; set; } = new List<string>();
    }

    /// <summary>
    /// Core serialization, deserialization, and integrity verification engine for the Position Template Text (PTT) format.
    /// </summary>
    public class UniversalProtocolEngine
    {
        /// <summary>
/// Represents the outcome status of a PTT file write operation.
/// </summary>
        public enum FileWriteStatus
        {
            Success,       
            FileExists,     
            ValidationError,
            WriteError      
        }
        private StringBuilder _content = new StringBuilder();
        private StringBuilder _index = new StringBuilder();
        private string _currentFilePlatform = "OLD_NET";
        private static readonly Dictionary<string, Type> _typeTranslationMap = new Dictionary<string, Type>(StringComparer.OrdinalIgnoreCase)
{
    // Java
    { "String", typeof(string) },
    { "Integer", typeof(int) },
    { "Double", typeof(double) },
    { "BigDecimal", typeof(decimal) },
    { "Boolean", typeof(bool) },
    { "Long", typeof(long) },
    
    // Delphi / RAD Studio
    { "Real", typeof(double) },
    { "Extended", typeof(double) },
    { "AnsiString", typeof(string) },
    { "Int64", typeof(long) }
};
        /// <summary>
        /// Serializes the specified object into the Position Template Text (PTT) format and writes it to a file.
        /// </summary>
        /// <param name="rootObject">The source object or complex container to serialize.</param>
        /// <param name="filePath">The destination file path where the serialized content will be saved.</param>
        /// <param name="overwrite">If <c>true</c>, overwrites the destination file if it already exists; otherwise, returns <see cref="FileWriteStatus.FileExists"/>.</param>
        /// <returns>A <see cref="FileWriteStatus"/> value indicating the outcome of the write operation.</returns>
        public FileWriteStatus WriteToFile(object rootObject, string filePath, bool overwrite = false)
        {
            if (rootObject == null || string.IsNullOrWhiteSpace(filePath)) return FileWriteStatus.ValidationError;
            if (!overwrite && File.Exists(filePath))
            {
                return FileWriteStatus.FileExists;
            }
            _content.Clear();
            _index.Clear();
            Type rootType = rootObject.GetType();
            bool hasCollections = GetFieldsAndProps(rootType).Any(m =>
                typeof(IEnumerable).IsAssignableFrom(GetMemberType(m)) &&
                GetMemberType(m) != typeof(string));
            bool isComplexRoot = hasCollections;
            string platformValue = "NET_Framework_4.x";
            if (isComplexRoot)
            {
                var rootMembers = GetFieldsAndProps(rootType);
                foreach (var m in rootMembers)
                {
                    object val = GetMemberValue(m, rootObject);
                    _index.Append($"{m.Name}-{_content.Length}\x1E");
                    if (val == null)
                    {
                        _content.Append("[NULL]");
                        continue;
                    }
                    Type memberType = GetMemberType(m);
                    if (typeof(IEnumerable).IsAssignableFrom(memberType) && memberType != typeof(string))
                    {
                        string collectionData = ProcessCollection((IEnumerable)val, memberType);
                        _content.Append(collectionData);
                    }
                    else
                    {
                        string singleData = ProcessSingleObject(val);
                        _content.Append(singleData);
                    }

                }
                _index.Append($"Platform-{_content.Length}\x1E");
                _content.Append(platformValue);
            }
            else
            {
                _index.Append($"{rootType.Name}-{_content.Length}\x1E");
                _content.Append(ProcessSingleObject(rootObject));
                _index.Append($"Platform-{_content.Length}\x1E");
                _content.Append(platformValue);
            }
            string indexData = _index.ToString();
            string basePart = $"\x02{indexData}\x03\x1D";
            int baseLength = basePart.Length;
            int offsetValue = baseLength + 2;
            while (true)
            {
                int calculatedLength = baseLength + offsetValue.ToString().Length + 1;
                if (calculatedLength == offsetValue) break;
                offsetValue = calculatedLength;
            }
            string finalFileContent = $"{basePart}{offsetValue}\x1E" + _content.ToString();
            try
            {
                byte[] fileBytes = Encoding.UTF8.GetBytes(finalFileContent);
            File.WriteAllBytes(filePath, fileBytes);
                return FileWriteStatus.Success;
            }
            catch (Exception)
            {
                return FileWriteStatus.WriteError;
            }
        }

        private string ProcessCollection(IEnumerable list, Type listType)
        {
            if (list == null) return "[NULL]";

            if (listType.IsEnum || list.GetType().IsEnum)
            {
                return ProcessSingleObject(list);
            }
            Type itemType = listType.IsGenericType ? listType.GetGenericArguments()[0] : typeof(object);
            if (itemType.IsPrimitive || itemType == typeof(string) || itemType == typeof(decimal))
            {
                List<string> simpleValues = new List<string>();
                foreach (var item in list)
                {
                    string formatted = FormatValue(item);
                    if (string.IsNullOrEmpty(formatted))
                    {
                        formatted = " ";
                    }
                    simpleValues.Add(formatted);
                }
                StringBuilder pb = new StringBuilder();
                pb.Append("[TEMPLATE:");
                pb.Append($"Value({GetFriendlyTypeName(itemType)})\x1B]");
                pb.Append("[");
                pb.Append(string.Join("\x1B", simpleValues));
                pb.Append("]");
                return pb.ToString();
            }
            IEnumerator enumerator = list.GetEnumerator();
            var members = GetFieldsAndProps(itemType);
            StringBuilder collectionBuilder = new StringBuilder();
            collectionBuilder.Append("[TEMPLATE:");
            collectionBuilder.Append(string.Join("\x1B", members.Select(m => $"{m.Name}({GetFriendlyTypeName(GetMemberType(m))})")));
            collectionBuilder.Append("\x1B]");
            if (!enumerator.MoveNext())
            {
                collectionBuilder.Append("[]");
                return collectionBuilder.ToString();
            }
            collectionBuilder.Append("[");
            bool isFirstRow = true;
            do
            {
                if (!isFirstRow) collectionBuilder.Append("\x1C");
                List<string> rowValues = new List<string>();
                foreach (var m in members)
                {
                    object rawVal = GetMemberValue(m, enumerator.Current);
                    Type memberType = GetMemberType(m);
                    if (rawVal == null)
                    {
                        rowValues.Add("[NULL]");
                        continue;
                    }
                    bool isNestedCollection = typeof(IEnumerable).IsAssignableFrom(memberType) &&
                                              memberType != typeof(string) &&
                                              !memberType.IsEnum;
                    if (isNestedCollection)
                    {
                        rowValues.Add(ProcessCollection((IEnumerable)rawVal, memberType));
                    }
                    else if (memberType.IsClass && memberType != typeof(string))
                    {
                        rowValues.Add(ProcessSingleObject(rawVal));
                    }
                    else
                    {
                        rowValues.Add(memberType.IsEnum ? rawVal.ToString() : FormatValue(rawVal));
                    }
                }
                collectionBuilder.Append(string.Join("\x1B", rowValues));
                isFirstRow = false;
            } while (enumerator.MoveNext());
            collectionBuilder.Append("]");
            return collectionBuilder.ToString();
        }

        private string ProcessSingleObject(object obj)
        {
            if (obj == null) return "[NULL]";
            Type objType = obj.GetType();
            if (objType.IsEnum)
            {
                return obj.ToString();
            }
            var members = GetFieldsAndProps(objType);
            StringBuilder objectBuilder = new StringBuilder();
            objectBuilder.Append("[TEMPLATE:");
            objectBuilder.Append(string.Join("\x1B", members.Select(m => $"{m.Name}({GetFriendlyTypeName(GetMemberType(m))})")));
            objectBuilder.Append("\x1B][");
            List<string> rowValues = new List<string>();
            foreach (var m in members)
            {
                object rawVal = GetMemberValue(m, obj);
                Type memberType = GetMemberType(m);
                if (rawVal == null)
                {
                    rowValues.Add("[NULL]");
                    continue;
                }
                bool isNestedCollection = typeof(IEnumerable).IsAssignableFrom(memberType) &&
                                          memberType != typeof(string) &&
                                          !memberType.IsEnum;

                if (isNestedCollection)
                {
                    rowValues.Add(ProcessCollection((IEnumerable)rawVal, memberType));
                }
                else if (memberType.IsClass && memberType != typeof(string))
                {
                    rowValues.Add(ProcessSingleObject(rawVal));
                }
                else
                {
                    rowValues.Add(memberType.IsEnum ? rawVal.ToString() : FormatValue(rawVal));
                }
            }
            objectBuilder.Append(string.Join("\x1B", rowValues));
            objectBuilder.Append("]");
            return objectBuilder.ToString();
        }

        private string FormatValue(object val)
        {
            if (val == null) return "NULL";
            Type t = val.GetType();
            if (val is double d)
            {
                if (double.IsNaN(d)) return "NaN";
                if (double.IsPositiveInfinity(d)) return "Infinity";
                if (double.IsNegativeInfinity(d)) return "-Infinity";
                return d.ToString("G17", System.Globalization.CultureInfo.InvariantCulture);
            }
            if (val is float f)
            {
                return f.ToString("G9", System.Globalization.CultureInfo.InvariantCulture);
            }
            if (val is decimal dec)
            {
                return dec.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            if (val is DateTime dt)
            {
                return dt.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
            }
            if (t.IsPrimitive || val is string || t.IsEnum)
            {
                return Convert.ToString(val, System.Globalization.CultureInfo.InvariantCulture);
            }
            return null;
        }

        private string GetFriendlyTypeName(Type type)
        {
            if (type.IsGenericType)
            {
                string genericName = type.Name.Split('`')[0];
                string argName = type.GetGenericArguments()[0].Name;
                return $"{genericName}<{argName}>";
            }
            return type.Name;
        }


        private MemberInfo[] GetFieldsAndProps(Type type)
        {
            var flags = BindingFlags.Public | BindingFlags.Instance;
            var properties = type.GetProperties(flags)
                                 .Where(p => p.GetIndexParameters().Length == 0)
                                 .Where(p => p.Name != "Length" && p.Name != "Capacity")
                                 .Cast<MemberInfo>();
            var fields = type.GetFields(flags)
                             .Where(f => f.Name != "value__")
                             .Cast<MemberInfo>();
            return properties.Concat(fields).OrderBy(m => m.Name).ToArray();
        }

        private Type GetMemberType(MemberInfo member)
        {
            if (member is PropertyInfo prop) return prop.PropertyType;
            if (member is FieldInfo field) return field.FieldType;
            throw new NotSupportedException("Object error.");
        }

        private object GetMemberValue(MemberInfo member, object obj)
        {
            if (member is PropertyInfo prop) return prop.GetValue(obj);
            if (member is FieldInfo field) return field.GetValue(obj);
            throw new NotSupportedException("Object error.");
        }

        private void SetMemberValue(MemberInfo member, object obj, object value)
        {
            if (member is PropertyInfo prop) { if (prop.CanWrite) prop.SetValue(obj, value); }
            else if (member is FieldInfo field) field.SetValue(obj, value);
        }
        /// <summary>
        /// Deserializes a Position Template Text (PTT) file into a strongly-typed object of type <typeparamref name="T"/>.
        /// </summary>
        /// <typeparam name="T">The target class type to populate. Must have a parameterless constructor.</typeparam>
        /// <param name="filePath">The path to the PTT file to read.</param>
        /// <returns>An instance of <typeparamref name="T"/> populated with matching data from the file, or the default value of <typeparamref name="T"/> if the file is missing or invalid.</returns>
        public T ReadFromFile<T>(string filePath) where T : new()
        {
            if (!File.Exists(filePath)) return default(T);
            string fileContent = File.ReadAllText(filePath, Encoding.UTF8);
            int hashMarkerIdx = fileContent.LastIndexOf("\x1E[HASH:");
            if (hashMarkerIdx != -1)
            {
                fileContent = fileContent.Substring(0, hashMarkerIdx);
            }
            int closeIndexBrace = fileContent.IndexOf('\x03');
            if (closeIndexBrace == -1 || !fileContent.StartsWith("\x02")) return default(T);
            string indexRaw = fileContent.Substring(1, closeIndexBrace - 1);
            var indexMap = ParseHeaderIndex(indexRaw);
            int offsetStart = fileContent.IndexOf('\x1D', closeIndexBrace);
            if (offsetStart == -1) return default(T);
            int offsetEnd = fileContent.IndexOf('\x1E', offsetStart);
            if (offsetEnd == -1) return default(T);
            int contentDataStartOffset = int.Parse(fileContent.Substring(offsetStart + 1, offsetEnd - (offsetStart + 1)));
            T rootObject = new T();
            Type rootType = typeof(T);
            if (indexMap.ContainsKey(rootType.Name))
            {
                int sectionGlobalPos = contentDataStartOffset + indexMap[rootType.Name];
                var simpleInstance = ReadUniversalBlock(fileContent, sectionGlobalPos, rootType);
                if (simpleInstance != null) return (T)simpleInstance;
            }
            var currentClassMembers = GetFieldsAndProps(rootType);
            foreach (var m in currentClassMembers)
            {
                if (!indexMap.ContainsKey(m.Name)) continue;
                int sectionGlobalPos = contentDataStartOffset + indexMap[m.Name];
                if (fileContent.Substring(sectionGlobalPos, Math.Min(6, fileContent.Length - sectionGlobalPos)) == "[NULL]")
                {
                    SetMemberValue(m, rootObject, null);
                    continue;
                }
                Type memberType = GetMemberType(m);
                object memberInstance = ReadUniversalBlock(fileContent, sectionGlobalPos, memberType);
                SetMemberValue(m, rootObject, memberInstance);
            }
            return rootObject;
        }

        private object ReadUniversalBlock(string content, int startPos, Type targetType)
        {
            int templateStart = content.IndexOf("[TEMPLATE:", startPos);
            if (templateStart == -1) return null;
            int templateEnd = content.IndexOf(']', templateStart);
            if (templateEnd == -1) return null;
            string templateStr = content.Substring(templateStart + 10, templateEnd - (templateStart + 10));
            var templateFields = templateStr.Split(new char[] { '\x1B' }, StringSplitOptions.RemoveEmptyEntries)
                                            .Select(f => {
                                                var parts = f.Split('(');
                                                string name = parts[0].Trim();
                                                string typeStr = parts.Length > 1 ? parts[1].Replace(")", "").Trim() : "String";
                                                return new { Name = name, IsCollection = typeStr.StartsWith("List") };
                                            }).ToArray();

            int dataStart = templateEnd + 1;
            if (dataStart >= content.Length || content[dataStart] != '[') return null;
            int braceCounter = 0;
            int dataEnd = -1;
            for (int idx = dataStart; idx < content.Length; idx++)
            {
                if (content[idx] == '[') braceCounter++;
                else if (content[idx] == ']')
                {
                    braceCounter--;
                    if (braceCounter == 0) { dataEnd = idx; break; }
                }
            }
            if (dataEnd == -1) return null;
            string rawDataBlock = content.Substring(dataStart + 1, dataEnd - dataStart - 1);
            if (typeof(IEnumerable).IsAssignableFrom(targetType) && targetType != typeof(string))
            {
                IList listInstance = (IList)Activator.CreateInstance(targetType);
                Type itemType = targetType.GetGenericArguments()[0];
                if (string.IsNullOrEmpty(rawDataBlock)) return listInstance;
                if (itemType.IsPrimitive || itemType == typeof(string) || itemType == typeof(decimal))
                {
                    var elements = rawDataBlock.Split(new char[] { '\x1B' }, StringSplitOptions.None);
                    foreach (var elem in elements)
                    {
                        listInstance.Add(ConvertValue(elem, itemType));
                    }
                    return listInstance;
                }
                List<string> rows = SplitIgnoringBracesUniversal(rawDataBlock, '\x1C');
                foreach (var row in rows)
                {
                    if (string.IsNullOrEmpty(row)) continue;
                    object itemInstance = Activator.CreateInstance(itemType);
                    PopulateObjectFromTokens(itemInstance, row.Trim(), templateFields);
                    listInstance.Add(itemInstance);
                }
                return listInstance;
            }
            else 
            {
                object objInstance = Activator.CreateInstance(targetType);
                PopulateObjectFromTokens(objInstance, rawDataBlock, templateFields);
                return objInstance;
            }
        }

        private void PopulateObjectFromTokens(object obj, string data, dynamic[] templateFields)
        {
            var members = GetFieldsAndProps(obj.GetType());
            List<string> tokens = SplitIgnoringBracesUniversal(data, '\x1B');
            for (int i = 0; i < templateFields.Length && i < tokens.Count; i++)
            {
                string memberName = templateFields[i].Name;
                string tokenValue = tokens[i];
                var m = members.FirstOrDefault(x => x.Name == memberName);
                if (m == null || tokenValue == "NULL" || tokenValue == "[NULL]") continue;
                Type mType = GetMemberType(m);
                if (tokenValue.Contains("[TEMPLATE:"))
                {
                    int nestedStart = tokenValue.IndexOf("[TEMPLATE:");
                    object nestedObj = ReadUniversalBlock(tokenValue, nestedStart, mType);
                    SetMemberValue(m, obj, nestedObj);
                }
                else if (typeof(IEnumerable).IsAssignableFrom(mType) && mType != typeof(string))
                {
                    IList listInstance = (IList)Activator.CreateInstance(mType);
                    Type itemType = mType.GetGenericArguments()[0];

                    if (!string.IsNullOrEmpty(tokenValue) && tokenValue != "NULL" && tokenValue != "[NULL]")
                    {
                        string cleanToken = tokenValue.Trim();
                        if (cleanToken.StartsWith("[") && cleanToken.EndsWith("]"))
                        {
                            cleanToken = cleanToken.Substring(1, cleanToken.Length - 2);
                        }
                        if (cleanToken.StartsWith("\x1A") && cleanToken.EndsWith("\x19"))
                        {
                            cleanToken = cleanToken.Substring(1, cleanToken.Length - 2);
                        }
                        var subElements = cleanToken.Split(new char[] { '\x1B' }, StringSplitOptions.RemoveEmptyEntries);
                        foreach (var subVal in subElements)
                        {
                            listInstance.Add(itemType == typeof(string) ? subVal : ConvertValue(subVal, itemType));
                        }
                    }
                    SetMemberValue(m, obj, listInstance);
                }
                else 
                {
                    object val = mType.IsEnum ? Enum.Parse(mType, tokenValue) : ConvertValue(tokenValue, mType);
                    SetMemberValue(m, obj, val);
                }
            }
        }
        private List<string> SplitIgnoringBracesUniversal(string data, char separator)
        {
            List<string> result = new List<string>();
            StringBuilder currentToken = new StringBuilder();
            int braceCount = 0;
            foreach (char c in data)
            {
                if (c == '[') braceCount++;
                else if (c == ']') braceCount--;
                if (c == separator && braceCount == 0)
                {
                    result.Add(currentToken.ToString());
                    currentToken.Clear();
                }
                else
                {
                    currentToken.Append(c);
                }
            }
            result.Add(currentToken.ToString());
            return result;
        }

        /// <summary>
        /// Converts a raw string representation from a Position Template Text (PTT) stream into the specified .NET target <see cref="Type"/>.
        /// Supports primitives, nullable types, ISO 8601 and localized dates, culture-invariant floating-point numbers (including <c>NaN</c> and <c>Infinity</c>), enums, and flat collections formatted as <c>{item1|item2}</c>.
        /// </summary>
        /// <param name="valStr">The raw string value to convert.</param>
        /// <param name="targetType">The target .NET <see cref="Type"/> to convert the value into.</param>
        /// <returns>The converted object instance matching <paramref name="targetType"/>, or <c>null</c> if the input is empty or <c>"NULL"</c>.</returns>
        public object ConvertValue(string valStr, Type targetType)
        {
            if (valStr == "NULL" || string.IsNullOrEmpty(valStr)) return null;
            Type underlyingType = Nullable.GetUnderlyingType(targetType);
            if (underlyingType != null)
            {
                targetType = underlyingType;
            }
            if (targetType == typeof(DateTime))
            {
                if (DateTime.TryParse(valStr, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime isoDt))
                    return isoDt;

                string cleanDate = valStr.Replace(" г.", "").Trim();
                if (DateTime.TryParse(cleanDate, System.Globalization.CultureInfo.GetCultureInfo("bg-BG"), System.Globalization.DateTimeStyles.None, out DateTime bgDt))
                    return bgDt;

                if (DateTime.TryParse(valStr, out DateTime localDt))
                    return localDt;

                return DateTime.MinValue;
            }
            if (targetType == typeof(double) || targetType == typeof(float) || targetType == typeof(decimal))
            {
                string safeValStr = valStr.Replace(',', '.').Trim();

                if (targetType == typeof(double))
                {
                    if (safeValStr == "∞" || safeValStr.Equals("infinity", StringComparison.OrdinalIgnoreCase))
                        return double.PositiveInfinity;
                    if (safeValStr == "-∞" || safeValStr.Equals("-infinity", StringComparison.OrdinalIgnoreCase))
                        return double.NegativeInfinity;
                    if (safeValStr.Equals("n/a", StringComparison.OrdinalIgnoreCase) || safeValStr.Equals("nan", StringComparison.OrdinalIgnoreCase))
                        return double.NaN;

                    if (double.TryParse(safeValStr, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out double dVal))
                        return dVal;
                    return 0.0;
                }

                if (targetType == typeof(float))
                {
                    if (float.TryParse(safeValStr, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out float fVal))
                        return fVal;
                    return 0f;
                }

                if (targetType == typeof(decimal))
                {
                    if (decimal.TryParse(safeValStr, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out decimal decVal))
                        return decVal;
                    return 0m;
                }
            }
            if (typeof(IEnumerable).IsAssignableFrom(targetType) && targetType != typeof(string))
            {
                if (valStr.StartsWith("{") && valStr.EndsWith("}"))
                {
                    string pureItems = valStr.Substring(1, valStr.Length - 2);
                    Type itemType = targetType.IsArray ? targetType.GetElementType() : targetType.GetGenericArguments()[0];

                    if (string.IsNullOrEmpty(pureItems))
                    {
                        return targetType.IsArray ? Array.CreateInstance(itemType, 0) : Activator.CreateInstance(targetType);
                    }
                    string[] subValues = pureItems.Split('|');
                    if (targetType.IsArray)
                    {
                        Array arrayInstance = Array.CreateInstance(itemType, subValues.Length);
                        for (int i = 0; i < subValues.Length; i++)
                        {
                            arrayInstance.SetValue(ConvertValue(subValues[i], itemType), i);
                        }
                        return arrayInstance;
                    }
                    else
                    {
                        IList listInstance = (IList)Activator.CreateInstance(targetType);
                        foreach (var subVal in subValues)
                        {
                            listInstance.Add(ConvertValue(subVal, itemType));
                        }
                        return listInstance;
                    }
                }
            }
            if (targetType.IsEnum)
            {
                return Enum.Parse(targetType, valStr, ignoreCase: true);
            }
            return Convert.ChangeType(valStr, targetType, System.Globalization.CultureInfo.InvariantCulture);
        }

        private Dictionary<string, int> ParseHeaderIndex(string indexRaw)
        {
            var map = new Dictionary<string, int>();
            var parts = indexRaw.Split(new char[] { '\x1E' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var part in parts)
            {
                int dashIdx = part.LastIndexOf('-');
                if (dashIdx != -1)
                {
                    string name = part.Substring(0, dashIdx);
                    int offset = int.Parse(part.Substring(dashIdx + 1));
                    if (!map.ContainsKey(name)) map.Add(name, offset);
                }
            }
            return map;
        }
        /// <summary>
        /// Computes a SHA-256 cryptographic checksum of the specified Position Template Text (PTT) file and appends it as an integrity seal (<c>[HASH:...]</c>).
        /// </summary>
        /// <param name="filePath">The path to the target PTT file.</param>
        /// <exception cref="FileNotFoundException">Thrown when the specified file does not exist.</exception>

        public void AppendHashToFile(string filePath)
        {
           
            if (!File.Exists(filePath)) throw new FileNotFoundException("File not found.");
            string fileContent = File.ReadAllText(filePath, Encoding.UTF8);
            if (fileContent.Contains("\x1E[HASH:"))
                throw new InvalidOperationException("The file already contains a SHA-256 integrity hash.");
            string hash;
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] inputBytes = Encoding.UTF8.GetBytes(fileContent);
                byte[] hashBytes = sha256.ComputeHash(inputBytes);
                hash = BitConverter.ToString(hashBytes).Replace("-", "");
            }
            string updatedContent = $"{fileContent}\x1E[HASH:{hash}]";
            File.WriteAllBytes(filePath, Encoding.UTF8.GetBytes(updatedContent));
        }

        /// <summary>
        /// Inspects a Position Template Text (PTT) file to extract its structural sections, runtime platform metadata, and cryptographic integrity status.
        /// </summary>
        /// <param name="filePath">The path to the target PTT file.</param>
        /// <param name="mode">The inspection mode: pass <c>"1"</c> for a fast header/structure scan only, or any other value (e.g., <c>"2"</c>) to include full SHA-256 hash and signature verification.</param>
        /// <returns>A <see cref="FileInspectionResult"/> object containing detected sections, platform info, and security/integrity status.</returns>
        /// <exception cref="FileNotFoundException">Thrown when the specified file does not exist.</exception>
        public FileInspectionResult InspectFile(string filePath, string mode)
        {
            if (!File.Exists(filePath)) throw new FileNotFoundException("File not found.");
            FileInspectionResult result = new FileInspectionResult();
            string rawIndex = "";
            using (StreamReader reader = new StreamReader(filePath, Encoding.UTF8))
            {
                StringBuilder sb = new StringBuilder();
                int ch;
                while ((ch = reader.Read()) != -1)
                {
                    char character = (char)ch;
                    if (character == '\x03') break;
                    sb.Append(character);
                }
                rawIndex = sb.ToString();
            }
            if (rawIndex.StartsWith("\x02")) rawIndex = rawIndex.Substring(1);
            string[] tokens = rawIndex.Split(new char[] { '\x1E' }, StringSplitOptions.RemoveEmptyEntries);
            Dictionary<string, int> temporaryIndexMap = new Dictionary<string, int>();
            for (int i = 0; i < tokens.Length; i++)
            {
                int separatorIdx = tokens[i].LastIndexOf('\x1F');
                if (separatorIdx == -1)
                {
                    separatorIdx = tokens[i].LastIndexOf('-');
                }
                if (separatorIdx != -1)
                {
                    string sectionName = tokens[i].Substring(0, separatorIdx).Trim();
                    int offsetVal = int.Parse(tokens[i].Substring(separatorIdx + 1));
                    temporaryIndexMap[sectionName] = offsetVal;
                    if (sectionName != "Platform")
                    {
                        result.DetectedSections.Add(sectionName);
                    }
                }
            }
            result.RootTypeName = "OLD_NET";
            string fullFileContent = File.ReadAllText(filePath, Encoding.UTF8);
            if (temporaryIndexMap.ContainsKey("Platform"))
            {
                int closeIndexBrace = fullFileContent.IndexOf('\x03');
                int offsetStartTmp = fullFileContent.IndexOf('\x1D', closeIndexBrace);
                int offsetEndTmp = fullFileContent.IndexOf('\x1E', offsetStartTmp);
                if (offsetStartTmp != -1 && offsetEndTmp != -1)
                {
                    int contentDataStartOffsetTmp = int.Parse(fullFileContent.Substring(offsetStartTmp + 1, offsetEndTmp - (offsetStartTmp + 1)));
                    int globalPlatformPos = contentDataStartOffsetTmp + temporaryIndexMap["Platform"];
                    int hashStart = fullFileContent.IndexOf("\x1E[HASH:", globalPlatformPos);
                    int sigStartTmp = fullFileContent.IndexOf("\x1E[SIG:", globalPlatformPos);
                    int stopIndex = fullFileContent.Length;
                    if (hashStart != -1 && sigStartTmp != -1) stopIndex = Math.Min(hashStart, sigStartTmp);
                    else if (hashStart != -1) stopIndex = hashStart;
                    else if (sigStartTmp != -1) stopIndex = sigStartTmp;
                    string rawPlatform = fullFileContent.Substring(globalPlatformPos, stopIndex - globalPlatformPos).Trim();
                    StringBuilder cleanPlatformBuilder = new StringBuilder();
                    foreach (char c in rawPlatform)
                    {
                        if (c >= 32)
                        {
                            cleanPlatformBuilder.Append(c);
                        }
                    }
                    result.RootTypeName = cleanPlatformBuilder.ToString();
                }
            }
            if (mode == "1") return result;
            string cleanData = fullFileContent;
            int hashMarkerIndex = fullFileContent.IndexOf("\x1E[HASH:");
            int sigMarkerIndex = fullFileContent.IndexOf("\x1E[SIG:");
            string embeddedHash = null;
            List<string> base64Signatures = new List<string>();
            int earliestMarker = -1;
            if (hashMarkerIndex != -1 && sigMarkerIndex != -1) earliestMarker = Math.Min(hashMarkerIndex, sigMarkerIndex);
            else if (hashMarkerIndex != -1) earliestMarker = hashMarkerIndex;
            else if (sigMarkerIndex != -1) earliestMarker = sigMarkerIndex;
            if (earliestMarker != -1)
            {
                cleanData = fullFileContent.Substring(0, earliestMarker);
            }
            if (hashMarkerIndex != -1)
            {
                result.SecurityStatus = "Hash Protected";
                int hashStart = hashMarkerIndex + "\x1E[HASH:".Length;
                int hashEnd = fullFileContent.IndexOf("]", hashStart);
                if (hashEnd != -1) embeddedHash = fullFileContent.Substring(hashStart, hashEnd - hashStart);
            }
            if (sigMarkerIndex != -1)
            {
                result.SecurityStatus = string.IsNullOrEmpty(embeddedHash) ? "Officially Signed with QES" : "Hashed and Signed with QES";
                int currentIndex = sigMarkerIndex;
                while (currentIndex != -1)
                {
                    int sigStart = currentIndex + "\x1E[SIG:".Length;
                    int sigEnd = fullFileContent.IndexOf("]", sigStart);
                    if (sigEnd != -1)
                    {
                        base64Signatures.Add(fullFileContent.Substring(sigStart, sigEnd - sigStart));
                        currentIndex = fullFileContent.IndexOf("\x1E[SIG:", sigEnd);
                    }
                    else break;
                }
            }
            if (embeddedHash != null)
            {
                string calculatedHash = ComputeSha256String(cleanData);
                if (calculatedHash != embeddedHash)
                {
                    result.IsCorrupted = true;
                    result.SecurityStatus = "TAMPERED / MODIFIED AFTER CREATION!";
                }
            }
            return result;
        }

        private string ComputeSha256String(string input)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] inputBytes = Encoding.UTF8.GetBytes(input);
                byte[] hashBytes = sha256.ComputeHash(inputBytes);
                return BitConverter.ToString(hashBytes).Replace("-", "");
            }
        }
        /// <summary>
        /// Extracts and deserializes a single, specific section from a Position Template Text (PTT) file directly by its index name, without loading the entire document structure.
        /// </summary>
        /// <typeparam name="T">The target type to deserialize the section into. Must have a parameterless constructor.</typeparam>
        /// <param name="filePath">The path to the PTT file.</param>
        /// <param name="targetMemberName">The exact name of the section/member in the header index (e.g., <c>"Titul_data"</c> or <c>"Measur_Datas"</c>).</param>
        /// <returns>An instance of <typeparamref name="T"/> containing the requested section's data, or the default value of <typeparamref name="T"/> if the file or section is not found.</returns>
        public T ReadSpecificObjectFromFile<T>(string filePath, string targetMemberName) where T : new()
        {
            if (!File.Exists(filePath)) return default(T);
            string fileContent = File.ReadAllText(filePath, Encoding.UTF8);
            int hashMarkerIdx = fileContent.LastIndexOf("\x1E[HASH:");
            if (hashMarkerIdx != -1)
            {
                fileContent = fileContent.Substring(0, hashMarkerIdx);
            }
            int closeIndexBrace = fileContent.IndexOf('\x03');
            if (closeIndexBrace == -1 || !fileContent.StartsWith("\x02")) return default(T);
            string indexRaw = fileContent.Substring(1, closeIndexBrace - 1);
            var indexMap = ParseHeaderIndex(indexRaw);
            if (!indexMap.ContainsKey(targetMemberName)) return default(T);
            int offsetStart = fileContent.IndexOf('\x1D', closeIndexBrace);
            if (offsetStart == -1) return default(T);
            int offsetEnd = fileContent.IndexOf('\x1E', offsetStart);
            if (offsetEnd == -1) return default(T);
            int contentDataStartOffset = int.Parse(fileContent.Substring(offsetStart + 1, offsetEnd - (offsetStart + 1)));
            int sectionGlobalPos = contentDataStartOffset + indexMap[targetMemberName];
            if (fileContent.Substring(sectionGlobalPos, Math.Min(6, fileContent.Length - sectionGlobalPos)) == "[NULL]")
            {
                return default(T);
            }
            Type targetType = typeof(T);
            object resultInstance = ReadUniversalBlock(fileContent, sectionGlobalPos, targetType);
            if (resultInstance == null) return default(T);
            return (T)resultInstance;
        }
        /// <summary>
        /// Dynamically reads and reconstructs a specific section from a Position Template Text (PTT) file without requiring compile-time class definitions.
        /// </summary>
        /// <param name="filePath">The path to the target PTT file.</param>
        /// <param name="targetMemberName">The exact name of the section/member in the header index (e.g., <c>"Titul_data"</c> or <c>"Measur_Datas"</c>).</param>
        /// <returns>
        /// A dynamically constructed <see cref="Dictionary{TKey, TValue}"/> (for single objects) or <see cref="List{Object}"/> (for collections) populated according to the file's embedded templates, or <c>null</c> if the file or section is missing.
        /// </returns>
        public object ReadDynamicObjectFromFile(string filePath, string targetMemberName)
        {
            if (!File.Exists(filePath)) return null;
            string fileContent = File.ReadAllText(filePath, Encoding.UTF8);
            int hashMarkerIdx = fileContent.LastIndexOf("\x1E[HASH:");
            if (hashMarkerIdx != -1)
            {
                fileContent = fileContent.Substring(0, hashMarkerIdx);
            }
            int closeIndexBrace = fileContent.IndexOf('\x03');
            if (closeIndexBrace == -1 || !fileContent.StartsWith("\x02")) return null;
            string indexRaw = fileContent.Substring(1, closeIndexBrace - 1);
            var indexMap = ParseHeaderIndex(indexRaw);
            if (!indexMap.ContainsKey(targetMemberName)) return null;
            string currentFilePlatform = "OLD_NET";
            if (indexMap.ContainsKey("Platform"))
            {
                int offsetStartTmp = fileContent.IndexOf('\x1D', closeIndexBrace);
                int offsetEndTmp = fileContent.IndexOf('\x1E', offsetStartTmp);
                if (offsetStartTmp != -1 && offsetEndTmp != -1)
                {
                    int contentDataStartOffsetTmp = int.Parse(fileContent.Substring(offsetStartTmp + 1, offsetEndTmp - (offsetStartTmp + 1)));
                    int globalPlatformPos = contentDataStartOffsetTmp + indexMap["Platform"];
                    int hashStart = fileContent.IndexOf("[HASH:", globalPlatformPos);
                    int sigStartTmp = fileContent.IndexOf("\x1E[SIG:", globalPlatformPos);
                    int stopIndex = fileContent.Length;
                    if (hashStart != -1) stopIndex = hashStart;
                    else if (sigStartTmp != -1) stopIndex = sigStartTmp;
                    string rawPlatform = fileContent.Substring(globalPlatformPos, stopIndex - globalPlatformPos).Trim();
                    StringBuilder cleanPlatformBuilder = new StringBuilder();
                    foreach (char c in rawPlatform) { if (c >= 32) cleanPlatformBuilder.Append(c); }
                    currentFilePlatform = cleanPlatformBuilder.ToString();
                }
            }
            int offsetStart = fileContent.IndexOf('\x1D', closeIndexBrace);
            if (offsetStart == -1) return null;
            int offsetEnd = fileContent.IndexOf('\x1E', offsetStart);
            if (offsetEnd == -1) return null;
            int contentDataStartOffset = int.Parse(fileContent.Substring(offsetStart + 1, offsetEnd - (offsetStart + 1)));
            int sectionGlobalPos = contentDataStartOffset + indexMap[targetMemberName];
            if (fileContent.Substring(sectionGlobalPos, Math.Min(6, fileContent.Length - sectionGlobalPos)) == "[NULL]")
            {
                return null;
            }
            return ReadDynamicBlockRecursive(fileContent, sectionGlobalPos, currentFilePlatform);
        }

        private object ReadDynamicBlockRecursive(string content, int startPos, string platform)
        {
            int templateStart = content.IndexOf("[TEMPLATE:", startPos);
            if (templateStart == -1) return null;
            int templateEnd = content.IndexOf(']', templateStart);
            if (templateEnd == -1) return null;
            string templateStr = content.Substring(templateStart + 10, templateEnd - (templateStart + 10));
            var rawFields = templateStr.Split(new char[] { '\x1B' }, StringSplitOptions.RemoveEmptyEntries);
            List<KeyValuePair<string, string>> templateSchema = new List<KeyValuePair<string, string>>();
            foreach (var field in rawFields)
            {
                string[] tokens = field.Split('(');
                if (tokens.Length == 2)
                {
                    templateSchema.Add(new KeyValuePair<string, string>(tokens[0].Trim(), tokens[1].Replace(")", "").Trim()));
                }
            }
            int dataStart = templateEnd + 1;
            if (dataStart >= content.Length || content[dataStart] != '[') return null;
            int braceCounter = 0;
            int dataEnd = -1;
            for (int idx = dataStart; idx < content.Length; idx++)
            {
                if (content[idx] == '[') braceCounter++;
                else if (content[idx] == ']')
                {
                    braceCounter--;
                    if (braceCounter == 0) { dataEnd = idx; break; }
                }
            }
            if (dataEnd == -1) return null;
            string rawDataBlock = content.Substring(dataStart + 1, dataEnd - dataStart - 1);
            bool isCollection = (templateSchema.Count == 1 && templateSchema[0].Value.StartsWith("List")) ||
                                SplitIgnoringBracesUniversal(rawDataBlock, '\x1C').Count > 1 ||
                                (rawDataBlock.Contains("\x1C") && !rawDataBlock.EndsWith("\x1C"));
            if (isCollection)
            {
                var dynamicList = new List<object>();
                if (templateSchema.Count == 1 && (templateSchema[0].Value == "List<String>" || templateSchema[0].Value.Contains("List<Int") || templateSchema[0].Value.Contains("List<Double>")))
                {
                    var elements = rawDataBlock.Split(new char[] { '\x1B' }, StringSplitOptions.None);
                    foreach (var elem in elements)
                    {
                        dynamicList.Add(elem == "NULL" ? null : elem); // Пазим ги като чисти текстови стойности
                    }
                    return dynamicList;
                }
                List<string> rows = SplitIgnoringBracesUniversal(rawDataBlock, '\x1C');
                foreach (var row in rows)
                {
                    if (string.IsNullOrEmpty(row)) continue;
                    dynamicList.Add(PopulateDynamicRecord(row.Trim(), templateSchema, platform));
                }
                return dynamicList;
            }
            else
            {
                return PopulateDynamicRecord(rawDataBlock, templateSchema, platform);
            }
        }

        private Dictionary<string, object> PopulateDynamicRecord(string data, List<KeyValuePair<string, string>> schema, string platform)
        {
            var dynamicRecord = new Dictionary<string, object>();
            List<string> tokens = SplitIgnoringBracesUniversal(data, '\x1B');
            for (int i = 0; i < schema.Count && i < tokens.Count; i++)
            {
                string fieldName = schema[i].Key;
                string rawType = schema[i].Value;
                string tokenValue = tokens[i];
                if (tokenValue == "NULL" || tokenValue == "[NULL]")
                {
                    dynamicRecord[fieldName] = null;
                    continue;
                }
                if (tokenValue.Contains("[TEMPLATE:"))
                {
                    int nestedStart = tokenValue.IndexOf("[TEMPLATE:");
                    dynamicRecord[fieldName] = ReadDynamicBlockRecursive(tokenValue, nestedStart, platform);
                }
                else 
                {
                    Type targetType = typeof(string);
                    if (_typeTranslationMap.ContainsKey(rawType)) targetType = _typeTranslationMap[rawType];
                    else targetType = Type.GetType("System." + rawType) ?? typeof(string);
                    dynamicRecord[fieldName] = ConvertValue(tokenValue, targetType);
                }
            }
            return dynamicRecord;
        }
    }
}
